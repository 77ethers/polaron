/*
 * Polaron-128f Constant-Time C99 Implementation (libpolaron) with runtime
 * AVX2 4-way Keccak & F_251 vector acceleration + portable C99 fallback.
 *
 * Security hygiene:
 *   - Zero `% 251` integer divisions (uses branchless 64-bit Barrett reduction).
 *   - Zero secret-dependent branches in F_251 and F_{251^17} arithmetic.
 *   - Constant-time canonical range checks and digest comparisons.
 *   - Explicit volatile memory zeroization for all secret stack buffers.
 *   - Zero dynamic memory allocation (no malloc/free) and zero external deps.
 *   - 100% bit-for-bit compatible with Polaron-128f v0.1 SPEC & JSON KATs.
 */

#include "polaron.h"
#include "keccak.h"
#include "keccak_x4.h"
#include "polaron_arith.h"
#include "ct_verify.h"
#include <string.h>

#define Q          251U
#define N_SITES    56U
#define M_DIRS     56U
#define NUM_PAIRS  1596U   /* N_SITES * (N_SITES + 1) / 2 */
#define TAU        17U
#define F_NEG_C    237U    /* -14 mod 251 = 237 */
#define F_NEG_1    250U    /* -1  mod 251 = 250 */
#define TREE_DEPTH 8U
#define M_LEAVES   250U
#define PAD_LEN    18U
#define MAIN_LEN   73U     /* N_SITES + TAU */
#define VEC_LEN    91U     /* MAIN_LEN + PAD_LEN */

/* =========================================================================
 * Constant-Time Primitives & Modular Arithmetic mod 251
 * ========================================================================= */

void polaron_zeroize(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
}

static inline uint64_t load64_le(const uint8_t *p) {
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void store64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32);
    p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48);
    p[7] = (uint8_t)(v >> 56);
}

/* Constant-time Barrett reduction mod 251 for any uint32_t x < 2^31. */
static inline uint8_t ct_mod251_u32(uint32_t x) {
    uint32_t q = (uint32_t)(((uint64_t)x * 17111423ULL) >> 32);
    uint32_t r = x - q * 251U;
    uint32_t sub = r - 251U;
    uint32_t mask_ge = polaron_ct_barrier_u32((sub >> 31) - 1U); /* 0xFFFFFFFF if r >= 251 else 0 */
    return (uint8_t)(r - (251U & mask_ge));
}

static inline uint8_t ct_add251(uint8_t a, uint8_t b) {
    uint32_t s = (uint32_t)a + (uint32_t)b;
    uint32_t sub = s - 251U;
    uint32_t mask_ge = polaron_ct_barrier_u32((sub >> 31) - 1U);
    return (uint8_t)(s - (251U & mask_ge));
}

static inline uint8_t ct_sub251(uint8_t a, uint8_t b) {
    uint32_t d = (uint32_t)a + 251U - (uint32_t)b;
    uint32_t sub = d - 251U;
    uint32_t mask_ge = polaron_ct_barrier_u32((sub >> 31) - 1U);
    return (uint8_t)(d - (251U & mask_ge));
}

static int ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (int)diff;
}

/* Returns 0 if every byte in buf[0..len-1] is strictly < Q (251), else -1. */
static int ct_check_canonical(const uint8_t *buf, size_t len) {
    uint32_t bad = 0;
    for (size_t i = 0; i < len; i++) {
        /* (buf[i] - 251) has bit 31 set iff buf[i] < 251 */
        uint32_t diff = (uint32_t)buf[i] - 251U;
        bad |= (~(diff >> 31)) & 1U;
    }
    return bad ? -1 : 0;
}

/* Constant-time SHAKE256 sampler for secret witness s (count <= 136, bound == 251). */
static void sample_fq_xof_sk_ct(
    uint8_t *out,
    size_t count,
    const char *domain,
    const uint8_t *in1, size_t len1
) {
    keccak_ctx ctx;
    shake256_init(&ctx);
    shake256_absorb(&ctx, (const uint8_t *)domain, strlen(domain));
    if (len1) shake256_absorb(&ctx, in1, len1);
    shake256_finalize(&ctx);

    uint8_t block[KECCAK_RATE_256];
    shake256_squeeze(block, sizeof(block), &ctx);
    size_t produced = polaron_compact_lt251_136(out, count, block);

    /* Probability of needing a 2nd Keccak block for count=56 is < 10^-60. */
    uint8_t need_more = (uint8_t)(produced < count);
    POLARON_CT_DECLASSIFY(&need_more, sizeof(need_more));
    if (need_more) {
        POLARON_CT_DECLASSIFY(&produced, sizeof(produced));
        while (produced < count) {
            shake256_squeeze(block, sizeof(block), &ctx);
            for (size_t i = 0; i < sizeof(block) && produced < count; i++) {
                uint8_t v = block[i];
                POLARON_CT_DECLASSIFY(&v, 1);
                if (v < (uint8_t)Q) {
                    out[produced++] = block[i];
                }
            }
        }
    }
    polaron_zeroize(block, sizeof(block));
    polaron_zeroize(&ctx, sizeof(ctx));
}

/* Streaming SHAKE256 rejection sampler (for public challenge derivations CH1/DELTA). */
static void sample_fq_xof(
    uint8_t *out,
    size_t count,
    uint8_t bound,
    const char *domain,
    const uint8_t *in1, size_t len1,
    const uint8_t *in2, size_t len2,
    const uint8_t *in3, size_t len3
) {
    keccak_ctx ctx;
    shake256_init(&ctx);
    shake256_absorb(&ctx, (const uint8_t *)domain, strlen(domain));
    if (len1) shake256_absorb(&ctx, in1, len1);
    if (len2) shake256_absorb(&ctx, in2, len2);
    if (len3) shake256_absorb(&ctx, in3, len3);
    shake256_finalize(&ctx);

    uint8_t block[KECCAK_RATE_256];
    uint8_t compacted[KECCAK_RATE_256];
    size_t produced = 0;
    if (bound == 251U) {
        while (produced < count) {
            shake256_squeeze(block, sizeof(block), &ctx);
            size_t valid = polaron_compact_lt251_136(compacted, sizeof(compacted), block);
            if (valid >= 73U) {
                size_t take = count - produced;
                if (valid < take) take = valid;
                memcpy(out + produced, compacted, take);
                produced += take;
            } else {
                for (size_t i = 0; i < sizeof(block) && produced < count; i++) {
                    if (block[i] < 251U) out[produced++] = block[i];
                }
            }
        }
    } else {
        while (produced < count) {
            shake256_squeeze(block, sizeof(block), &ctx);
            for (size_t i = 0; i < sizeof(block) && produced < count; i++) {
                if (block[i] < bound) {
                    out[produced++] = block[i];
                }
            }
        }
    }
    polaron_zeroize(block, sizeof(block));
    polaron_zeroize(compacted, sizeof(compacted));
    polaron_zeroize(&ctx, sizeof(ctx));
}

/* Fast branchless rejection sampler for PUBLIC XOF streams (crystal H/J). */
static void sample_fq_xof_public(
    uint8_t *out,
    size_t count,
    uint8_t bound,
    const char *domain,
    const uint8_t *in1, size_t len1,
    const uint8_t *in2, size_t len2,
    const uint8_t *in3, size_t len3
) {
    keccak_ctx ctx;
    shake256_init(&ctx);
    shake256_absorb(&ctx, (const uint8_t *)domain, strlen(domain));
    if (len1) shake256_absorb(&ctx, in1, len1);
    if (len2) shake256_absorb(&ctx, in2, len2);
    if (len3) shake256_absorb(&ctx, in3, len3);
    shake256_finalize(&ctx);

    uint8_t block[KECCAK_RATE_256];
    uint8_t compacted[KECCAK_RATE_256];
    size_t produced = 0;
    if (bound == 251U) {
        while (produced < count) {
            for (size_t w = 0; w < 17U; w++) {
                store64_le(block + w * 8U, ctx.s[w]);
            }
            size_t valid = polaron_compact_lt251_136(compacted, sizeof(compacted), block);
            if (valid >= 73U) {
                size_t take = count - produced;
                if (valid < take) take = valid;
                memcpy(out + produced, compacted, take);
                produced += take;
            } else {
                for (size_t i = 0; i < sizeof(block) && produced < count; i++) {
                    if (block[i] < 251U) out[produced++] = block[i];
                }
            }
            if (produced < count) {
                keccak_f1600(ctx.s);
            }
        }
        return;
    }

    while (produced < count) {
        shake256_squeeze(block, sizeof(block), &ctx);
        for (size_t i = 0; i < sizeof(block) && produced < count; i++) {
            if (block[i] < bound) {
                out[produced++] = block[i];
            }
        }
    }
}

/* =========================================================================
 * Extension Field K = F_251[X] / (X^17 + X + 14) — Fully Constant-Time
 * ========================================================================= */

static void k_add(uint8_t out[TAU], const uint8_t a[TAU], const uint8_t b[TAU]) {
    for (size_t i = 0; i < TAU; i++) {
        out[i] = ct_add251(a[i], b[i]);
    }
}

static void k_sub(uint8_t out[TAU], const uint8_t a[TAU], const uint8_t b[TAU]) {
    for (size_t i = 0; i < TAU; i++) {
        out[i] = ct_sub251(a[i], b[i]);
    }
}

static void k_mul(uint8_t out[TAU], const uint8_t a[TAU], const uint8_t b[TAU]) {
    uint32_t tmp[2 * TAU - 1];
    memset(tmp, 0, sizeof(tmp));
    for (size_t i = 0; i < TAU; i++) {
        uint32_t ai = a[i];
        for (size_t j = 0; j < TAU; j++) {
            tmp[i + j] += ai * (uint32_t)b[j];
        }
    }
    /* Reduce mod X^17 + X + 14 => X^(17+k) = 250*X^(1+k) + 237*X^k (mod 251).
     * Max tmp[17..32] <= 16*250*250 = 1e6, so deferred reduction stays < 5e8 < 2^31. */
    for (size_t k = 0; k < TAU - 1U; k++) {
        uint32_t hi = tmp[TAU + k];
        tmp[k + 1] += F_NEG_1 * hi;
        tmp[k]     += F_NEG_C * hi;
    }
    for (size_t i = 0; i < TAU; i++) {
        out[i] = ct_mod251_u32(tmp[i]);
    }
}

static void k_mul_x_pow(uint8_t out[TAU], const uint8_t a[TAU], size_t shift) {
    uint32_t tmp[2 * TAU];
    memset(tmp, 0, sizeof(tmp));
    for (size_t i = 0; i < TAU; i++) {
        tmp[i + shift] = a[i];
    }
    for (size_t i = TAU + shift; i > TAU; i--) {
        size_t idx = i - 1;
        uint32_t coef = ct_mod251_u32(tmp[idx]);
        size_t k = idx - TAU;
        tmp[k + 1] += F_NEG_1 * coef;
        tmp[k]     += F_NEG_C * coef;
    }
    for (size_t i = 0; i < TAU; i++) {
        out[i] = ct_mod251_u32(tmp[i]);
    }
}

static void k_scale_base(uint8_t out[TAU], uint8_t scalar, const uint8_t a[TAU]) {
    uint32_t s = scalar;
    for (size_t i = 0; i < TAU; i++) {
        out[i] = ct_mod251_u32(s * (uint32_t)a[i]);
    }
}

/* =========================================================================
 * Polaron Crystal Tensor & Directional Operators
 * ========================================================================= */

typedef struct {
    uint8_t H[M_DIRS][N_SITES];
    uint8_t J[M_DIRS][NUM_PAIRS];
} polaron_crystal;

static void crystal_expand(polaron_crystal *c, const uint8_t crystal_seed[32]) {
    sample_fq_xof_public(&c->H[0][0], M_DIRS * N_SITES,   (uint8_t)Q, "POLARON128F-V1-H", crystal_seed, 32, NULL, 0, NULL, 0);
    sample_fq_xof_public(&c->J[0][0], M_DIRS * NUM_PAIRS, (uint8_t)Q, "POLARON128F-V1-J", crystal_seed, 32, NULL, 0, NULL, 0);
}

static void crystal_conductivity(uint8_t out[M_DIRS], const polaron_crystal *c, const uint8_t s[N_SITES]) {
    uint8_t pairs[NUM_PAIRS];
    size_t p = 0;
    for (size_t i = 0; i < N_SITES; i++) {
        uint32_t si = s[i];
        for (size_t j = i; j < N_SITES; j++) {
            pairs[p++] = ct_mod251_u32(si * (uint32_t)s[j]);
        }
    }
    for (size_t k = 0; k < M_DIRS; k++) {
        uint32_t acc = polaron_dot_u8(c->H[k], s, N_SITES)
                     + polaron_dot_u8(c->J[k], pairs, NUM_PAIRS);
        out[k] = ct_mod251_u32(acc);
    }
    polaron_zeroize(pairs, sizeof(pairs));
}

static void crystal_quad_in_k(
    uint8_t out[TAU],
    const polaron_crystal *c,
    uint8_t W_cols[N_SITES][TAU],
    uint8_t gamma_k[M_DIRS][TAU]
) {
    uint8_t P_by_deg[TAU][NUM_PAIRS];
    size_t p_idx = 0;
    uint8_t prod[TAU];
    for (size_t i = 0; i < N_SITES; i++) {
        for (size_t j = i; j < N_SITES; j++) {
            k_mul(prod, W_cols[i], W_cols[j]);
            for (size_t d = 0; d < TAU; d++) {
                P_by_deg[d][p_idx] = prod[d];
            }
            p_idx++;
        }
    }

    uint8_t acc[TAU] = {0};
    uint8_t qk[TAU], term[TAU];
    uint32_t dot4[4];
    for (size_t k = 0; k < M_DIRS; k++) {
        const uint8_t *jk = c->J[k];
        for (size_t d = 0; d < 16; d += 4) {
            polaron_dot_u8_x4(dot4, jk, P_by_deg[d], P_by_deg[d + 1], P_by_deg[d + 2], P_by_deg[d + 3], NUM_PAIRS);
            qk[d + 0] = ct_mod251_u32(dot4[0]);
            qk[d + 1] = ct_mod251_u32(dot4[1]);
            qk[d + 2] = ct_mod251_u32(dot4[2]);
            qk[d + 3] = ct_mod251_u32(dot4[3]);
        }
        qk[16] = ct_mod251_u32(polaron_dot_u8(jk, P_by_deg[16], NUM_PAIRS));
        k_mul(term, gamma_k[k], qk);
        k_add(acc, acc, term);
    }
    memcpy(out, acc, TAU);
    polaron_zeroize(P_by_deg, sizeof(P_by_deg));
    polaron_zeroize(prod, sizeof(prod));
}

static void crystal_linear_in_k(
    uint8_t out[TAU],
    const polaron_crystal *c,
    uint8_t W_cols[N_SITES][TAU],
    uint8_t gamma_k[M_DIRS][TAU]
) {
    uint8_t W_by_deg[TAU][N_SITES];
    for (size_t i = 0; i < N_SITES; i++) {
        for (size_t d = 0; d < TAU; d++) {
            W_by_deg[d][i] = W_cols[i][d];
        }
    }
    uint8_t acc[TAU] = {0};
    uint8_t lk[TAU], term[TAU];
    uint32_t dot4[4];
    for (size_t k = 0; k < M_DIRS; k++) {
        const uint8_t *hk = c->H[k];
        for (size_t d = 0; d < 16; d += 4) {
            polaron_dot_u8_x4(dot4, hk, W_by_deg[d], W_by_deg[d + 1], W_by_deg[d + 2], W_by_deg[d + 3], N_SITES);
            lk[d + 0] = ct_mod251_u32(dot4[0]);
            lk[d + 1] = ct_mod251_u32(dot4[1]);
            lk[d + 2] = ct_mod251_u32(dot4[2]);
            lk[d + 3] = ct_mod251_u32(dot4[3]);
        }
        lk[16] = ct_mod251_u32(polaron_dot_u8(hk, W_by_deg[16], N_SITES));
        k_mul(term, gamma_k[k], lk);
        k_add(acc, acc, term);
    }
    memcpy(out, acc, TAU);
}

static void crystal_a1_in_k(
    uint8_t out[TAU],
    const polaron_crystal *c,
    uint8_t V_trees[TAU][VEC_LEN],
    const uint8_t s[N_SITES],
    uint8_t gamma_k[M_DIRS][TAU]
) {
    /* Precompute all 17 polar-pair vectors so c->J[k] is scanned only once! */
    uint8_t bpairs[TAU][NUM_PAIRS];
    for (size_t t = 0; t < TAU; t++) {
        const uint8_t *x = V_trees[t];
        size_t p = 0;
        for (size_t i = 0; i < N_SITES; i++) {
            uint32_t xi = x[i], yi = s[i];
            bpairs[t][p++] = ct_mod251_u32(2U * xi * yi);
            for (size_t j = i + 1; j < N_SITES; j++) {
                bpairs[t][p++] = ct_mod251_u32(xi * (uint32_t)s[j] + (uint32_t)x[j] * yi);
            }
        }
    }

    uint8_t acc[TAU] = {0};
    uint8_t elem[TAU], term[TAU];
    uint32_t jdot4[4], hdot4[4];
    for (size_t k = 0; k < M_DIRS; k++) {
        const uint8_t *jk = c->J[k];
        const uint8_t *hk = c->H[k];
        for (size_t t = 0; t < 16; t += 4) {
            polaron_dot_u8_x4(jdot4, jk, bpairs[t], bpairs[t + 1], bpairs[t + 2], bpairs[t + 3], NUM_PAIRS);
            polaron_dot_u8_x4(hdot4, hk, V_trees[t], V_trees[t + 1], V_trees[t + 2], V_trees[t + 3], N_SITES);
            elem[t + 0] = ct_mod251_u32(jdot4[0] + hdot4[0]);
            elem[t + 1] = ct_mod251_u32(jdot4[1] + hdot4[1]);
            elem[t + 2] = ct_mod251_u32(jdot4[2] + hdot4[2]);
            elem[t + 3] = ct_mod251_u32(jdot4[3] + hdot4[3]);
        }
        elem[16] = ct_mod251_u32(
            polaron_dot_u8(jk, bpairs[16], NUM_PAIRS) + polaron_dot_u8(hk, V_trees[16], N_SITES)
        );
        k_mul(term, gamma_k[k], elem);
        k_add(acc, acc, term);
    }
    memcpy(out, acc, TAU);
    polaron_zeroize(bpairs, sizeof(bpairs));
}

/* =========================================================================
 * Depth-8 GGM Binary Seed Tree (Scalar + Fast 4-Way Pre-Absorbed Keccak)
 * ========================================================================= */

typedef struct {
    uint64_t ggm_pre[6];    /* invariant first 48 bytes of "POLARON128F-V1-GGM" || sig_salt */
    uint64_t lc_pre[6];     /* invariant first 48 bytes of "POLARON128F-V1-LC"  || sig_salt */
    uint64_t lv_pre[6];     /* invariant first 48 bytes of "POLARON128F-V1-LV"  || sig_salt */
    uint8_t  ggm_tail[4][24]; /* bytes 48..71 */
    uint8_t  lc_tail[4][24];  /* bytes 48..71 */
    uint8_t  lv_tail[4][24];  /* bytes 48..71 */
    uint64_t st[25 * 4];    /* reusable 4-way Keccak scratch state (scrubbed once on sign exit) */
    uint8_t  ct_in[KECCAK_RATE_256];
} tree_batch_templates;

static void init_batch_templates(tree_batch_templates *tpl, const uint8_t sig_salt[32]) {
    uint8_t tmp[56];
    memset(tpl, 0, sizeof(*tpl));

    /* GGM: 18 + 32 = 50 prefix bytes (words 0..5 + tail[0..1]) */
    memcpy(tmp, "POLARON128F-V1-GGM", 18);
    memcpy(tmp + 18, sig_salt, 32);
    for (size_t w = 0; w < 6; w++) tpl->ggm_pre[w] = load64_le(tmp + w * 8U);
    for (size_t k = 0; k < 4; k++) {
        tpl->ggm_tail[k][0] = tmp[48];
        tpl->ggm_tail[k][1] = tmp[49];
        tpl->ggm_tail[k][21] = 0x1FU; /* byte 69 = 48 + 21 */
    }

    /* LC: 17 + 32 = 49 prefix bytes (words 0..5 + tail[0]) */
    memcpy(tmp, "POLARON128F-V1-LC", 17);
    memcpy(tmp + 17, sig_salt, 32);
    for (size_t w = 0; w < 6; w++) tpl->lc_pre[w] = load64_le(tmp + w * 8U);
    for (size_t k = 0; k < 4; k++) {
        tpl->lc_tail[k][0] = tmp[48];
        tpl->lc_tail[k][19] = 0x06U; /* byte 67 = 48 + 19 */
    }

    /* LV: 17 + 32 = 49 prefix bytes (words 0..5 + tail[0]) */
    memcpy(tmp, "POLARON128F-V1-LV", 17);
    memcpy(tmp + 17, sig_salt, 32);
    for (size_t w = 0; w < 6; w++) tpl->lv_pre[w] = load64_le(tmp + w * 8U);
    for (size_t k = 0; k < 4; k++) {
        tpl->lv_tail[k][0] = tmp[48];
        tpl->lv_tail[k][19] = 0x1FU; /* byte 67 = 48 + 19 */
    }
}

static inline void load_prefix6_and_pad(uint64_t st[100], const uint64_t pre[6]) {
    for (size_t w = 0; w < 6; w++) {
        uint64_t v = pre[w];
        size_t base = w << 2;
        st[base + 0] = v;
        st[base + 1] = v;
        st[base + 2] = v;
        st[base + 3] = v;
    }
    memset(st + 36, 0, sizeof(uint64_t) * (100U - 36U));
    st[64] = 0x8000000000000000ULL;
    st[65] = 0x8000000000000000ULL;
    st[66] = 0x8000000000000000ULL;
    st[67] = 0x8000000000000000ULL;
}

static void ggm_expand_node(
    uint8_t left[16],
    uint8_t right[16],
    const uint8_t node[16],
    const uint8_t sig_salt[32],
    uint8_t tree_id,
    uint16_t node_idx
) {
    uint8_t msg[72];
    memset(msg, 0, sizeof(msg));
    memcpy(msg, "POLARON128F-V1-GGM", 18);
    memcpy(msg + 18, sig_salt, 32);
    msg[50] = tree_id;
    msg[51] = (uint8_t)(node_idx & 0xFFU);
    msg[52] = (uint8_t)((node_idx >> 8) & 0xFFU);
    memcpy(msg + 53, node, 16);
    msg[69] = 0x1FU;

    uint64_t st[25];
    memset(st, 0, sizeof(st));
    for (size_t w = 0; w < 9; w++) {
        st[w] = load64_le(msg + w * 8U);
    }
    st[16] = 0x8000000000000000ULL;
    keccak_f1600(st);

    store64_le(left + 0, st[0]);
    store64_le(left + 8, st[1]);
    store64_le(right + 0, st[2]);
    store64_le(right + 8, st[3]);

    polaron_zeroize(msg, sizeof(msg));
    polaron_zeroize(st, sizeof(st));
}

static void ggm_expand_node_x4(
    tree_batch_templates *tpl,
    uint8_t *lefts[4],
    uint8_t *rights[4],
    const uint8_t *nodes_in[4],
    const uint8_t tree_ids[4],
    const uint16_t node_idxs[4]
) {
    uint64_t *st = tpl->st;
    load_prefix6_and_pad(st, tpl->ggm_pre);

    for (size_t k = 0; k < 4; k++) {
        uint8_t *b = tpl->ggm_tail[k];
        b[2] = tree_ids[k];
        b[3] = (uint8_t)(node_idxs[k] & 0xFFU);
        b[4] = (uint8_t)((node_idxs[k] >> 8) & 0xFFU);
        memcpy(b + 5, nodes_in[k], 16);
        st[24 + k] = load64_le(b + 0);
        st[28 + k] = load64_le(b + 8);
        st[32 + k] = load64_le(b + 16);
    }

    keccak_f1600_x4(st);

    for (size_t k = 0; k < 4; k++) {
        store64_le(lefts[k] + 0,  st[0 + k]);
        store64_le(lefts[k] + 8,  st[4 + k]);
        store64_le(rights[k] + 0, st[8 + k]);
        store64_le(rights[k] + 8, st[12 + k]);
    }
}

static void leaf_commit(
    uint8_t out[32],
    const uint8_t sig_salt[32],
    uint8_t tree_id,
    uint8_t leaf_0idx,
    const uint8_t lseed[16]
) {
    uint8_t msg[72];
    memset(msg, 0, sizeof(msg));
    memcpy(msg, "POLARON128F-V1-LC", 17);
    memcpy(msg + 17, sig_salt, 32);
    msg[49] = tree_id;
    msg[50] = leaf_0idx;
    memcpy(msg + 51, lseed, 16);
    msg[67] = 0x06U;

    uint64_t st[25];
    memset(st, 0, sizeof(st));
    for (size_t w = 0; w < 9; w++) {
        st[w] = load64_le(msg + w * 8U);
    }
    st[16] = 0x8000000000000000ULL;
    keccak_f1600(st);

    for (size_t w = 0; w < 4; w++) {
        store64_le(out + w * 8U, st[w]);
    }
    polaron_zeroize(msg, sizeof(msg));
    polaron_zeroize(st, sizeof(st));
}

static void leaf_commit_x4(
    tree_batch_templates *tpl,
    uint8_t *outs[4],
    const uint8_t tree_ids[4],
    const uint8_t leaves[4],
    const uint8_t *lseeds[4]
) {
    uint64_t *st = tpl->st;
    load_prefix6_and_pad(st, tpl->lc_pre);

    for (size_t k = 0; k < 4; k++) {
        uint8_t *b = tpl->lc_tail[k];
        b[1] = tree_ids[k];
        b[2] = leaves[k];
        memcpy(b + 3, lseeds[k], 16);
        st[24 + k] = load64_le(b + 0);
        st[28 + k] = load64_le(b + 8);
        st[32 + k] = load64_le(b + 16);
    }

    keccak_f1600_x4(st);

    for (size_t k = 0; k < 4; k++) {
        for (size_t w = 0; w < 4; w++) {
            store64_le(outs[k] + w * 8U, st[4U * w + k]);
        }
    }
}

static void expand_leaf_vec(
    uint8_t out[VEC_LEN],
    const uint8_t sig_salt[32],
    uint8_t tree_id,
    uint8_t leaf_0idx,
    const uint8_t lseed[16]
) {
    uint8_t msg[72];
    memset(msg, 0, sizeof(msg));
    memcpy(msg, "POLARON128F-V1-LV", 17);
    memcpy(msg + 17, sig_salt, 32);
    msg[49] = tree_id;
    msg[50] = leaf_0idx;
    memcpy(msg + 51, lseed, 16);
    msg[67] = 0x1FU;

    uint64_t st[25];
    memset(st, 0, sizeof(st));
    for (size_t w = 0; w < 9; w++) {
        st[w] = load64_le(msg + w * 8U);
    }
    st[16] = 0x8000000000000000ULL;
    keccak_f1600(st);

    size_t produced = 0;
    while (produced < VEC_LEN) {
        for (size_t w = 0; w < 17U && produced < VEC_LEN; w++) {
            uint64_t word = st[w];
            for (size_t b = 0; b < 8U && produced < VEC_LEN; b++) {
                uint8_t v = (uint8_t)(word >> (b * 8U));
                if (v < (uint8_t)Q) {
                    out[produced++] = v;
                }
            }
        }
        if (produced < VEC_LEN) {
            keccak_f1600(st);
        }
    }
    polaron_zeroize(msg, sizeof(msg));
    polaron_zeroize(st, sizeof(st));
}

static void expand_leaf_vec_x4(
    tree_batch_templates *tpl,
    uint8_t outs[4][VEC_LEN],
    const uint8_t tree_ids[4],
    const uint8_t leaves[4],
    const uint8_t *lseeds[4]
) {
    uint64_t *st = tpl->st;
    load_prefix6_and_pad(st, tpl->lv_pre);

    for (size_t k = 0; k < 4; k++) {
        uint8_t *b = tpl->lv_tail[k];
        b[1] = tree_ids[k];
        b[2] = leaves[k];
        memcpy(b + 3, lseeds[k], 16);
        st[24 + k] = load64_le(b + 0);
        st[28 + k] = load64_le(b + 8);
        st[32 + k] = load64_le(b + 16);
    }

    keccak_f1600_x4(st);

    for (size_t k = 0; k < 4; k++) {
        uint8_t *dst = outs[k];
        size_t produced = 0;
        for (size_t w = 0; w < 17U && produced < VEC_LEN; w++) {
            uint64_t word = st[4U * w + k];
            for (size_t b = 0; b < 8U && produced < VEC_LEN; b++) {
                uint8_t v = (uint8_t)(word >> (b * 8U));
                if (v < (uint8_t)Q) {
                    dst[produced++] = v;
                }
            }
        }
        if (produced < VEC_LEN) {
            /* Ultra-rare (< 10^-30) tail: finish squeezing lane k in scalar. */
            uint64_t lane_st[25];
            for (size_t i = 0; i < 25; i++) {
                lane_st[i] = st[4U * i + k];
            }
            while (produced < VEC_LEN) {
                keccak_f1600(lane_st);
                for (size_t w = 0; w < 17U && produced < VEC_LEN; w++) {
                    uint64_t word = lane_st[w];
                    for (size_t b = 0; b < 8U && produced < VEC_LEN; b++) {
                        uint8_t v = (uint8_t)(word >> (b * 8U));
                        if (v < (uint8_t)Q) {
                            dst[produced++] = v;
                        }
                    }
                }
            }
            polaron_zeroize(lane_st, sizeof(lane_st));
        }
    }
}

static void expand_leaf_vec_ct(
    uint8_t out[VEC_LEN],
    const uint8_t sig_salt[32],
    uint8_t tree_id,
    uint8_t leaf_0idx,
    const uint8_t lseed[16]
) {
    uint8_t msg[72];
    memset(msg, 0, sizeof(msg));
    memcpy(msg, "POLARON128F-V1-LV", 17);
    memcpy(msg + 17, sig_salt, 32);
    msg[49] = tree_id;
    msg[50] = leaf_0idx;
    memcpy(msg + 51, lseed, 16);
    msg[67] = 0x1FU;

    uint64_t st[25];
    memset(st, 0, sizeof(st));
    for (size_t w = 0; w < 9; w++) {
        st[w] = load64_le(msg + w * 8U);
    }
    st[16] = 0x8000000000000000ULL;
    keccak_f1600(st);

    uint8_t blk[KECCAK_RATE_256];
    for (size_t w = 0; w < 17U; w++) {
        store64_le(blk + w * 8U, st[w]);
    }
    size_t produced = polaron_compact_lt251_136(out, VEC_LEN, blk);

    uint8_t need_more = (uint8_t)(produced < VEC_LEN);
    POLARON_CT_DECLASSIFY(&need_more, sizeof(need_more));
    if (need_more) {
        /* Ultra-rare (< 10^-44) 2nd Keccak block fallback. */
        POLARON_CT_DECLASSIFY(&produced, sizeof(produced));
        while (produced < VEC_LEN) {
            keccak_f1600(st);
            for (size_t w = 0; w < 17U && produced < VEC_LEN; w++) {
                uint64_t word = st[w];
                for (size_t b = 0; b < 8U && produced < VEC_LEN; b++) {
                    uint8_t v = (uint8_t)(word >> (b * 8U));
                    POLARON_CT_DECLASSIFY(&v, 1);
                    if (v < (uint8_t)Q) {
                        out[produced++] = (uint8_t)(word >> (b * 8U));
                    }
                }
            }
        }
    }
    polaron_zeroize(msg, sizeof(msg));
    polaron_zeroize(st, sizeof(st));
    polaron_zeroize(blk, sizeof(blk));
}

static void expand_leaf_vec_x4_ct(
    tree_batch_templates *tpl,
    uint8_t outs[4][VEC_LEN],
    const uint8_t tree_ids[4],
    const uint8_t leaves[4],
    const uint8_t *lseeds[4]
) {
    uint64_t *st = tpl->st;
    load_prefix6_and_pad(st, tpl->lv_pre);

    for (size_t k = 0; k < 4; k++) {
        uint8_t *b = tpl->lv_tail[k];
        b[1] = tree_ids[k];
        b[2] = leaves[k];
        memcpy(b + 3, lseeds[k], 16);
        st[24 + k] = load64_le(b + 0);
        st[28 + k] = load64_le(b + 8);
        st[32 + k] = load64_le(b + 16);
    }

    keccak_f1600_x4(st);

    for (size_t k = 0; k < 4; k++) {
        for (size_t w = 0; w < 17U; w++) {
            store64_le(tpl->ct_in + w * 8U, st[4U * w + k]);
        }
        size_t produced = polaron_compact_lt251_136(outs[k], VEC_LEN, tpl->ct_in);
        uint8_t need_more = (uint8_t)(produced < VEC_LEN);
        POLARON_CT_DECLASSIFY(&need_more, sizeof(need_more));
        if (need_more) {
            /* Ultra-rare (< 10^-44) 2nd Keccak block fallback. */
            POLARON_CT_DECLASSIFY(&produced, sizeof(produced));
            uint64_t lane_st[25];
            for (size_t i = 0; i < 25; i++) {
                lane_st[i] = st[4U * i + k];
            }
            while (produced < VEC_LEN) {
                keccak_f1600(lane_st);
                for (size_t w = 0; w < 17U && produced < VEC_LEN; w++) {
                    uint64_t word = lane_st[w];
                    for (size_t b = 0; b < 8U && produced < VEC_LEN; b++) {
                        uint8_t v = (uint8_t)(word >> (b * 8U));
                        POLARON_CT_DECLASSIFY(&v, 1);
                        if (v < (uint8_t)Q) {
                            outs[k][produced++] = (uint8_t)(word >> (b * 8U));
                        }
                    }
                }
            }
            polaron_zeroize(lane_st, sizeof(lane_st));
        }
    }
}

static void derive_ch1(
    uint8_t H_prime[PAD_LEN][MAIN_LEN],
    uint8_t gamma_k[M_DIRS][TAU],
    const uint8_t h_com[32],
    const uint8_t msg_hash[32],
    const uint8_t pk[POLARON128F_PK_BYTES]
) {
    uint8_t vals[PAD_LEN * MAIN_LEN + M_DIRS * TAU];
    sample_fq_xof(
        vals, sizeof(vals), (uint8_t)Q,
        "POLARON128F-V1-CH1",
        h_com, 32, msg_hash, 32, pk, POLARON128F_PK_BYTES
    );
    memcpy(&H_prime[0][0], vals, PAD_LEN * MAIN_LEN);
    memcpy(&gamma_k[0][0], vals + PAD_LEN * MAIN_LEN, M_DIRS * TAU);
}

static void apply_h_chk(
    uint8_t out[PAD_LEN],
    uint8_t H_prime[PAD_LEN][MAIN_LEN],
    const uint8_t vec[VEC_LEN]
) {
    for (size_t r = 0; r < PAD_LEN; r++) {
        uint32_t acc = vec[MAIN_LEN + r] + polaron_dot_u8(H_prime[r], vec, MAIN_LEN);
        out[r] = ct_mod251_u32(acc);
    }
}

static void derive_delta(
    uint8_t delta[TAU],
    const uint8_t h_eval[32],
    const uint8_t msg_hash[32],
    const uint8_t pk[POLARON128F_PK_BYTES]
) {
    sample_fq_xof(
        delta, TAU, (uint8_t)M_LEAVES,
        "POLARON128F-V1-DELTA",
        h_eval, 32, msg_hash, 32, pk, POLARON128F_PK_BYTES
    );
    for (size_t j = 0; j < TAU; j++) {
        delta[j] = (uint8_t)(delta[j] + 1U);
    }
}

static void expand_sk_internal(
    uint8_t crystal_seed[32],
    uint8_t s[N_SITES],
    polaron_crystal *crystal,
    uint8_t pk[POLARON128F_PK_BYTES],
    const uint8_t sk_seed[POLARON128F_SK_BYTES]
) {
    keccak_ctx ctx;
    shake256_init(&ctx);
    shake256_absorb(&ctx, (const uint8_t *)"POLARON128F-V1-CSEED", 20);
    shake256_absorb(&ctx, sk_seed, 32);
    shake256_finalize(&ctx);
    shake256_squeeze(crystal_seed, 32, &ctx);
    polaron_zeroize(&ctx, sizeof(ctx));

    /* crystal_seed is public pk[0..31]; declassify before public crystal expansion. */
    POLARON_CT_DECLASSIFY(crystal_seed, 32);
    sample_fq_xof_sk_ct(s, N_SITES, "POLARON128F-V1-SK", sk_seed, 32);
    crystal_expand(crystal, crystal_seed);
    memcpy(pk, crystal_seed, 32);
    crystal_conductivity(pk + 32, crystal, s);
}

/* =========================================================================
 * Public API Implementation
 * ========================================================================= */

int polaron128f_keygen_seed(
    uint8_t pk[POLARON128F_PK_BYTES],
    uint8_t sk_seed[POLARON128F_SK_BYTES],
    const uint8_t seed[POLARON128F_SK_BYTES]
) {
    if (!pk || !sk_seed || !seed) return -1;
    uint8_t seed_copy[POLARON128F_SK_BYTES];
    uint8_t crystal_seed[32];
    uint8_t s[N_SITES];
    polaron_crystal crystal;

    memcpy(seed_copy, seed, POLARON128F_SK_BYTES);
    expand_sk_internal(crystal_seed, s, &crystal, pk, seed_copy);
    memcpy(sk_seed, seed_copy, POLARON128F_SK_BYTES);

    polaron_zeroize(seed_copy, sizeof(seed_copy));
    polaron_zeroize(s, sizeof(s));
    polaron_zeroize(&crystal, sizeof(crystal));
    return 0;
}

int polaron128f_sign_hedged(
    uint8_t sig[POLARON128F_SIG_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t sk_seed[POLARON128F_SK_BYTES],
    const uint8_t opt_rand[32]
) {
    if (!sig || (!msg && msg_len > 0) || !sk_seed || !opt_rand) return -1;

    uint8_t sk_copy[POLARON128F_SK_BYTES];
    uint8_t rand_copy[32];
    memcpy(sk_copy, sk_seed, sizeof(sk_copy));
    memcpy(rand_copy, opt_rand, sizeof(rand_copy));

    uint8_t crystal_seed[32];
    uint8_t s[N_SITES];
    uint8_t pk[POLARON128F_PK_BYTES];
    polaron_crystal crystal;
    expand_sk_internal(crystal_seed, s, &crystal, pk, sk_copy);

    /* msg_hash and hedged sig_salt */
    uint8_t msg_hash[32], sig_salt[32];
    {
        keccak_ctx ctx;
        sha3_256_init(&ctx);
        sha3_256_absorb(&ctx, (const uint8_t *)"POLARON128F-V1-MSG", 18);
        if (msg_len) sha3_256_absorb(&ctx, msg, msg_len);
        sha3_256_final(msg_hash, &ctx);

        sha3_256_init(&ctx);
        sha3_256_absorb(&ctx, (const uint8_t *)"POLARON128F-V1-SALT", 19);
        sha3_256_absorb(&ctx, sk_copy, 32);
        sha3_256_absorb(&ctx, rand_copy, 32);
        sha3_256_absorb(&ctx, msg_hash, 32);
        sha3_256_final(sig_salt, &ctx);
        polaron_zeroize(&ctx, sizeof(ctx));
    }

    uint8_t trees_nodes[TAU][512][16];
    uint8_t trees_lc[TAU][M_LEAVES][32];
    uint8_t u_trees[TAU][VEC_LEN];
    uint8_t V_trees[TAU][VEC_LEN];

    tree_batch_templates tpl;
    init_batch_templates(&tpl, sig_salt);

    keccak_ctx h_com_ctx;
    sha3_256_init(&h_com_ctx);
    sha3_256_absorb(&h_com_ctx, (const uint8_t *)"POLARON128F-V1-HCOM", 19);
    sha3_256_absorb(&h_com_ctx, sig_salt, 32);
    sha3_256_absorb(&h_com_ctx, pk, POLARON128F_PK_BYTES);
    sha3_256_absorb(&h_com_ctx, msg_hash, 32);

    /* Process trees 0..15 in 4 batches of 4 parallel trees */
    for (uint8_t base = 0; base < 16U; base += 4U) {
        uint8_t tids[4] = { base, (uint8_t)(base + 1U), (uint8_t)(base + 2U), (uint8_t)(base + 3U) };

        /* 4-way root derivation */
        keccak_x4_ctx rctx4;
        shake256_x4_init(&rctx4);
        shake256_x4_absorb_same(&rctx4, (const uint8_t *)"POLARON128F-V1-ROOT", 19);
        shake256_x4_absorb_same(&rctx4, sk_copy, 32);
        shake256_x4_absorb_same(&rctx4, sig_salt, 32);
        shake256_x4_absorb(&rctx4, &tids[0], &tids[1], &tids[2], &tids[3], 1);
        shake256_x4_finalize(&rctx4);
        shake256_x4_squeeze(
            trees_nodes[tids[0]][1], trees_nodes[tids[1]][1],
            trees_nodes[tids[2]][1], trees_nodes[tids[3]][1],
            16, &rctx4
        );
        polaron_zeroize(&rctx4, sizeof(rctx4));

        /* 4-way GGM expansion for all 255 internal nodes */
        for (uint16_t idx = 1; idx < 256U; idx++) {
            uint16_t idxs[4] = { idx, idx, idx, idx };
            uint8_t *lefts[4] = {
                trees_nodes[tids[0]][2U * idx], trees_nodes[tids[1]][2U * idx],
                trees_nodes[tids[2]][2U * idx], trees_nodes[tids[3]][2U * idx]
            };
            uint8_t *rights[4] = {
                trees_nodes[tids[0]][2U * idx + 1U], trees_nodes[tids[1]][2U * idx + 1U],
                trees_nodes[tids[2]][2U * idx + 1U], trees_nodes[tids[3]][2U * idx + 1U]
            };
            const uint8_t *parents[4] = {
                trees_nodes[tids[0]][idx], trees_nodes[tids[1]][idx],
                trees_nodes[tids[2]][idx], trees_nodes[tids[3]][idx]
            };
            ggm_expand_node_x4(&tpl, lefts, rights, parents, tids, idxs);
        }

        uint32_t u_acc[4][VEC_LEN];
        uint32_t v_acc[4][VEC_LEN];
        memset(u_acc, 0, sizeof(u_acc));
        memset(v_acc, 0, sizeof(v_acc));

        keccak_x4_ctx tctx4;
        sha3_256_x4_init(&tctx4);
        sha3_256_x4_absorb_same(&tctx4, (const uint8_t *)"POLARON128F-V1-TCOM", 19);
        sha3_256_x4_absorb(&tctx4, &tids[0], &tids[1], &tids[2], &tids[3], 1);

        uint8_t r_vecs[4][VEC_LEN];
        for (uint8_t leaf = 0; leaf < M_LEAVES; leaf++) {
            uint8_t larr[4] = { leaf, leaf, leaf, leaf };
            const uint8_t *lseeds[4] = {
                trees_nodes[tids[0]][256U + leaf], trees_nodes[tids[1]][256U + leaf],
                trees_nodes[tids[2]][256U + leaf], trees_nodes[tids[3]][256U + leaf]
            };
            uint8_t *lc_outs[4] = {
                trees_lc[tids[0]][leaf], trees_lc[tids[1]][leaf],
                trees_lc[tids[2]][leaf], trees_lc[tids[3]][leaf]
            };
            leaf_commit_x4(&tpl, lc_outs, tids, larr, lseeds);
            sha3_256_x4_absorb(&tctx4, lc_outs[0], lc_outs[1], lc_outs[2], lc_outs[3], 32);

            expand_leaf_vec_x4_ct(&tpl, r_vecs, tids, larr, lseeds);
            uint32_t neg_p = 251U - ((uint32_t)leaf + 1U);
            for (size_t k = 0; k < 4; k++) {
                polaron_leaf_acc_sign(u_acc[k], v_acc[k], r_vecs[k], neg_p, VEC_LEN);
            }
        }
        polaron_zeroize(r_vecs, sizeof(r_vecs));

        uint8_t tcoms[4][32];
        sha3_256_x4_final(tcoms[0], tcoms[1], tcoms[2], tcoms[3], &tctx4);
        polaron_zeroize(&tctx4, sizeof(tctx4));

        for (size_t k = 0; k < 4; k++) {
            sha3_256_absorb(&h_com_ctx, tcoms[k], 32);
            for (size_t i = 0; i < VEC_LEN; i++) {
                u_trees[tids[k]][i] = ct_mod251_u32(u_acc[k][i]);
                V_trees[tids[k]][i] = ct_mod251_u32(v_acc[k][i]);
            }
        }
        polaron_zeroize(u_acc, sizeof(u_acc));
        polaron_zeroize(v_acc, sizeof(v_acc));
    }

    /* Tree 16: intra-tree 4-way batching */
    {
        const uint8_t j = 16U;
        keccak_ctx rctx;
        shake256_init(&rctx);
        shake256_absorb(&rctx, (const uint8_t *)"POLARON128F-V1-ROOT", 19);
        shake256_absorb(&rctx, sk_copy, 32);
        shake256_absorb(&rctx, sig_salt, 32);
        shake256_absorb(&rctx, &j, 1);
        shake256_finalize(&rctx);
        shake256_squeeze(trees_nodes[j][1], 16, &rctx);
        polaron_zeroize(&rctx, sizeof(rctx));

        for (uint16_t idx = 1; idx < 4U; idx++) {
            ggm_expand_node(
                trees_nodes[j][2U * idx], trees_nodes[j][2U * idx + 1U],
                trees_nodes[j][idx], sig_salt, j, idx
            );
        }
        const uint8_t tids_16[4] = { j, j, j, j };
        for (uint16_t idx = 4U; idx < 256U; idx += 4U) {
            uint16_t idxs[4] = { idx, (uint16_t)(idx + 1U), (uint16_t)(idx + 2U), (uint16_t)(idx + 3U) };
            uint8_t *lefts[4] = {
                trees_nodes[j][2U * idxs[0]], trees_nodes[j][2U * idxs[1]],
                trees_nodes[j][2U * idxs[2]], trees_nodes[j][2U * idxs[3]]
            };
            uint8_t *rights[4] = {
                trees_nodes[j][2U * idxs[0] + 1U], trees_nodes[j][2U * idxs[1] + 1U],
                trees_nodes[j][2U * idxs[2] + 1U], trees_nodes[j][2U * idxs[3] + 1U]
            };
            const uint8_t *parents[4] = {
                trees_nodes[j][idxs[0]], trees_nodes[j][idxs[1]],
                trees_nodes[j][idxs[2]], trees_nodes[j][idxs[3]]
            };
            ggm_expand_node_x4(&tpl, lefts, rights, parents, tids_16, idxs);
        }

        uint32_t u_acc[VEC_LEN] = {0};
        uint32_t v_acc[VEC_LEN] = {0};

        keccak_ctx tctx;
        sha3_256_init(&tctx);
        sha3_256_absorb(&tctx, (const uint8_t *)"POLARON128F-V1-TCOM", 19);
        sha3_256_absorb(&tctx, &j, 1);

        uint8_t r_vecs[4][VEC_LEN];
        for (uint8_t leaf = 0; leaf < 248U; leaf += 4U) {
            uint8_t larr[4] = { leaf, (uint8_t)(leaf + 1U), (uint8_t)(leaf + 2U), (uint8_t)(leaf + 3U) };
            const uint8_t *lseeds[4] = {
                trees_nodes[j][256U + larr[0]], trees_nodes[j][256U + larr[1]],
                trees_nodes[j][256U + larr[2]], trees_nodes[j][256U + larr[3]]
            };
            uint8_t *lc_outs[4] = {
                trees_lc[j][larr[0]], trees_lc[j][larr[1]],
                trees_lc[j][larr[2]], trees_lc[j][larr[3]]
            };
            leaf_commit_x4(&tpl, lc_outs, tids_16, larr, lseeds);
            sha3_256_absorb(&tctx, trees_lc[j][leaf], 4U * 32U);

            expand_leaf_vec_x4_ct(&tpl, r_vecs, tids_16, larr, lseeds);
            for (size_t k = 0; k < 4; k++) {
                uint32_t neg_p = 251U - ((uint32_t)larr[k] + 1U);
                polaron_leaf_acc_sign(u_acc, v_acc, r_vecs[k], neg_p, VEC_LEN);
            }
        }
        for (uint8_t leaf = 248U; leaf < M_LEAVES; leaf++) {
            const uint8_t *lseed = trees_nodes[j][256U + leaf];
            leaf_commit(trees_lc[j][leaf], sig_salt, j, leaf, lseed);
            sha3_256_absorb(&tctx, trees_lc[j][leaf], 32);

            expand_leaf_vec_ct(r_vecs[0], sig_salt, j, leaf, lseed);
            uint32_t neg_p = 251U - ((uint32_t)leaf + 1U);
            polaron_leaf_acc_sign(u_acc, v_acc, r_vecs[0], neg_p, VEC_LEN);
        }
        polaron_zeroize(r_vecs, sizeof(r_vecs));

        uint8_t tcom[32];
        sha3_256_final(tcom, &tctx);
        sha3_256_absorb(&h_com_ctx, tcom, 32);

        for (size_t i = 0; i < VEC_LEN; i++) {
            u_trees[j][i] = ct_mod251_u32(u_acc[i]);
            V_trees[j][i] = ct_mod251_u32(v_acc[i]);
        }
        polaron_zeroize(u_acc, sizeof(u_acc));
        polaron_zeroize(v_acc, sizeof(v_acc));
    }

    uint8_t delta_0[N_SITES];
    for (size_t i = 0; i < N_SITES; i++) {
        delta_0[i] = ct_sub251(s[i], u_trees[0][i]);
    }
    sha3_256_absorb(&h_com_ctx, delta_0, N_SITES);

    uint8_t deltas_align[TAU - 1][VEC_LEN];
    for (size_t j = 1; j < TAU; j++) {
        for (size_t i = 0; i < VEC_LEN; i++) {
            deltas_align[j - 1][i] = ct_sub251(u_trees[0][i], u_trees[j][i]);
        }
        sha3_256_absorb(&h_com_ctx, deltas_align[j - 1], VEC_LEN);
    }

    uint8_t h_com[32];
    sha3_256_final(h_com, &h_com_ctx);

    /* Pass 2: Public Challenge 1 derived solely from public (h_com, msg_hash, pk). */
    POLARON_CT_DECLASSIFY(h_com, 32);
    POLARON_CT_DECLASSIFY(msg_hash, 32);
    POLARON_CT_DECLASSIFY(pk, POLARON128F_PK_BYTES);
    uint8_t H_prime[PAD_LEN][MAIN_LEN];
    uint8_t gamma_k[M_DIRS][TAU];
    derive_ch1(H_prime, gamma_k, h_com, msg_hash, pk);

    /* Pass 3: Consistency + Extension-Field Crystal Evaluation */
    uint8_t u_tilde[PAD_LEN];
    uint8_t V_tilde[TAU][PAD_LEN];
    apply_h_chk(u_tilde, H_prime, u_trees[0]);
    for (size_t j = 0; j < TAU; j++) {
        apply_h_chk(V_tilde[j], H_prime, V_trees[j]);
    }

    uint8_t V_s_cols[N_SITES][TAU];
    for (size_t i = 0; i < N_SITES; i++) {
        for (size_t j = 0; j < TAU; j++) {
            V_s_cols[i][j] = V_trees[j][i];
        }
    }

    uint8_t V_star[TAU] = {0};
    uint8_t v_star_r[TAU], shifted[TAU];
    for (size_t r = 0; r < TAU; r++) {
        for (size_t j = 0; j < TAU; j++) {
            v_star_r[j] = V_trees[j][N_SITES + r];
        }
        k_mul_x_pow(shifted, v_star_r, r);
        k_add(V_star, V_star, shifted);
    }

    uint8_t A1[TAU], A0[TAU], A1_tilde[TAU], A0_tilde[TAU];
    crystal_a1_in_k(A1, &crystal, V_trees, s, gamma_k);
    crystal_quad_in_k(A0, &crystal, V_s_cols, gamma_k);
    k_add(A1_tilde, A1, &u_trees[0][N_SITES]);
    k_add(A0_tilde, A0, V_star);

    uint8_t h_eval[32];
    {
        keccak_ctx ectx;
        sha3_256_init(&ectx);
        sha3_256_absorb(&ectx, (const uint8_t *)"POLARON128F-V1-HEVAL", 20);
        sha3_256_absorb(&ectx, h_com, 32);
        sha3_256_absorb(&ectx, u_tilde, PAD_LEN);
        for (size_t j = 0; j < TAU; j++) {
            sha3_256_absorb(&ectx, V_tilde[j], PAD_LEN);
        }
        sha3_256_absorb(&ectx, A1_tilde, TAU);
        sha3_256_absorb(&ectx, A0_tilde, TAU);
        sha3_256_final(h_eval, &ectx);
    }

    /* Pass 4: Public Challenge 2 derived solely from public (h_eval, msg_hash, pk). */
    POLARON_CT_DECLASSIFY(h_eval, 32);
    uint8_t delta_chal[TAU];
    derive_delta(delta_chal, h_eval, msg_hash, pk);

    /* Pass 5: Serialize fixed 4,363-byte signature */
    size_t off = 0;
    memcpy(sig + off, sig_salt, 32); off += 32;
    memcpy(sig + off, h_com, 32);    off += 32;
    memcpy(sig + off, h_eval, 32);   off += 32;
    memcpy(sig + off, delta_0, N_SITES); off += N_SITES;
    for (size_t j = 0; j < TAU - 1; j++) {
        memcpy(sig + off, deltas_align[j], VEC_LEN);
        off += VEC_LEN;
    }
    memcpy(sig + off, u_tilde, PAD_LEN); off += PAD_LEN;
    memcpy(sig + off, A1_tilde, TAU);    off += TAU;

    for (size_t j = 0; j < TAU; j++) {
        uint16_t hidden = (uint16_t)(delta_chal[j] - 1U);
        uint16_t cur = 256U + hidden;
        for (size_t lvl = 0; lvl < TREE_DEPTH; lvl++) {
            memcpy(sig + off, trees_nodes[j][cur ^ 1U], 16);
            off += 16;
            cur >>= 1;
        }
        memcpy(sig + off, trees_lc[j][hidden], 32);
        off += 32;
    }

    /* Scrub all secret buffers before returning */
    polaron_zeroize(sk_copy, sizeof(sk_copy));
    polaron_zeroize(rand_copy, sizeof(rand_copy));
    polaron_zeroize(s, sizeof(s));
    polaron_zeroize(trees_nodes, sizeof(trees_nodes));
    polaron_zeroize(trees_lc, sizeof(trees_lc));
    polaron_zeroize(u_trees, sizeof(u_trees));
    polaron_zeroize(V_trees, sizeof(V_trees));
    polaron_zeroize(V_s_cols, sizeof(V_s_cols));
    polaron_zeroize(V_star, sizeof(V_star));
    polaron_zeroize(A1, sizeof(A1));
    polaron_zeroize(A0, sizeof(A0));
    polaron_zeroize(A0_tilde, sizeof(A0_tilde));
    polaron_zeroize(&tpl, sizeof(tpl));
    polaron_zeroize(&crystal, sizeof(crystal));

    return (off == POLARON128F_SIG_BYTES) ? 0 : -1;
}

int polaron128f_verify(
    const uint8_t sig[POLARON128F_SIG_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t pk[POLARON128F_PK_BYTES]
) {
    if (!sig || (!msg && msg_len > 0) || !pk) return -1;

    const uint8_t *crystal_seed = pk;
    const uint8_t *v_pub = pk + 32;
    if (ct_check_canonical(v_pub, M_DIRS) != 0) return -1;

    size_t off = 0;
    const uint8_t *sig_salt = sig + off; off += 32;
    const uint8_t *h_com    = sig + off; off += 32;
    const uint8_t *h_eval   = sig + off; off += 32;
    const uint8_t *delta_0  = sig + off; off += N_SITES;
    const uint8_t *deltas_align = sig + off; off += (TAU - 1) * VEC_LEN;
    const uint8_t *u_tilde  = sig + off; off += PAD_LEN;
    const uint8_t *A1_tilde = sig + off; off += TAU;

    /* Strict canonical F_251 checks (anti-malleability) */
    if (ct_check_canonical(delta_0, N_SITES) != 0) return -1;
    if (ct_check_canonical(deltas_align, (TAU - 1) * VEC_LEN) != 0) return -1;
    if (ct_check_canonical(u_tilde, PAD_LEN) != 0) return -1;
    if (ct_check_canonical(A1_tilde, TAU) != 0) return -1;

    uint8_t msg_hash[32];
    {
        keccak_ctx ctx;
        sha3_256_init(&ctx);
        sha3_256_absorb(&ctx, (const uint8_t *)"POLARON128F-V1-MSG", 18);
        if (msg_len) sha3_256_absorb(&ctx, msg, msg_len);
        sha3_256_final(msg_hash, &ctx);
    }

    uint8_t H_prime[PAD_LEN][MAIN_LEN];
    uint8_t gamma_k[M_DIRS][TAU];
    derive_ch1(H_prime, gamma_k, h_com, msg_hash, pk);

    uint8_t delta_chal[TAU];
    derive_delta(delta_chal, h_eval, msg_hash, pk);

    keccak_ctx h_com_ctx;
    sha3_256_init(&h_com_ctx);
    sha3_256_absorb(&h_com_ctx, (const uint8_t *)"POLARON128F-V1-HCOM", 19);
    sha3_256_absorb(&h_com_ctx, sig_salt, 32);
    sha3_256_absorb(&h_com_ctx, pk, POLARON128F_PK_BYTES);
    sha3_256_absorb(&h_com_ctx, msg_hash, 32);

    uint8_t Q_aligned[TAU][VEC_LEN];
    uint8_t V_tilde_rec[TAU][PAD_LEN];

    tree_batch_templates tpl;
    init_batch_templates(&tpl, sig_salt);

    static const uint8_t zero_seed[16] = {0};
    uint8_t nodes4[4][512][16];
    uint8_t populated4[4][512];
    uint8_t r_vecs[4][VEC_LEN];

    /* Verify trees 0..15 in 4 batches of 4 parallel trees (100% SIMD lane utilization) */
    for (uint8_t base = 0; base < 16U; base += 4U) {
        uint8_t tids[4] = { base, (uint8_t)(base + 1U), (uint8_t)(base + 2U), (uint8_t)(base + 3U) };
        const uint8_t *hidden_lcs[4];
        uint8_t dj_vals[4];
        uint8_t hiddens[4];

        memset(populated4, 0, sizeof(populated4));
        for (size_t k = 0; k < 4; k++) {
            const uint8_t *path = sig + off; off += TREE_DEPTH * 16;
            hidden_lcs[k] = sig + off; off += 32;
            dj_vals[k] = delta_chal[tids[k]];
            hiddens[k] = (uint8_t)(dj_vals[k] - 1U);

            uint16_t cur = 256U + (uint16_t)hiddens[k];
            for (size_t lvl = 0; lvl < TREE_DEPTH; lvl++) {
                uint16_t sib = cur ^ 1U;
                memcpy(nodes4[k][sib], path + lvl * 16, 16);
                populated4[k][sib] = 1;
                cur >>= 1;
            }
        }

        /* Level-by-level GGM expansion: at depth d (1..7), each tree has 2^d - 1
           populated nodes, so across 4 trees the count is always 4*(2^d - 1)! */
        for (uint16_t depth = 1; depth < 8U; depth++) {
            uint16_t start = (uint16_t)(1U << depth);
            uint16_t end   = (uint16_t)(start << 1);
            uint8_t q_lane[512];
            uint16_t q_idx[512];
            size_t q_len = 0;

            for (size_t k = 0; k < 4; k++) {
                for (uint16_t idx = start; idx < end; idx++) {
                    if (populated4[k][idx]) {
                        q_lane[q_len] = (uint8_t)k;
                        q_idx[q_len] = idx;
                        q_len++;
                    }
                }
            }

            for (size_t q = 0; q + 4U <= q_len; q += 4U) {
                uint8_t b_tids[4];
                uint16_t b_idxs[4];
                uint8_t *lefts[4];
                uint8_t *rights[4];
                const uint8_t *parents[4];
                for (size_t m = 0; m < 4; m++) {
                    size_t ln = q_lane[q + m];
                    uint16_t idx = q_idx[q + m];
                    b_tids[m] = tids[ln];
                    b_idxs[m] = idx;
                    parents[m] = nodes4[ln][idx];
                    lefts[m]   = nodes4[ln][2U * idx];
                    rights[m]  = nodes4[ln][2U * idx + 1U];
                    populated4[ln][2U * idx] = 1;
                    populated4[ln][2U * idx + 1U] = 1;
                }
                ggm_expand_node_x4(&tpl, lefts, rights, parents, b_tids, b_idxs);
            }
        }

        keccak_x4_ctx tctx4;
        sha3_256_x4_init(&tctx4);
        sha3_256_x4_absorb_same(&tctx4, (const uint8_t *)"POLARON128F-V1-TCOM", 19);
        sha3_256_x4_absorb(&tctx4, &tids[0], &tids[1], &tids[2], &tids[3], 1);

        uint32_t q_acc[4][VEC_LEN];
        memset(q_acc, 0, sizeof(q_acc));
        uint8_t lc_buf[4][32];

        for (uint8_t leaf = 0; leaf < M_LEAVES; leaf++) {
            uint8_t larr[4] = { leaf, leaf, leaf, leaf };
            const uint8_t *lseeds[4];
            uint8_t *lc_outs[4] = { lc_buf[0], lc_buf[1], lc_buf[2], lc_buf[3] };
            for (size_t k = 0; k < 4; k++) {
                lseeds[k] = (leaf == hiddens[k]) ? zero_seed : nodes4[k][256U + leaf];
            }
            leaf_commit_x4(&tpl, lc_outs, tids, larr, lseeds);
            for (size_t k = 0; k < 4; k++) {
                if (leaf == hiddens[k]) {
                    memcpy(lc_buf[k], hidden_lcs[k], 32);
                }
            }
            sha3_256_x4_absorb(&tctx4, lc_buf[0], lc_buf[1], lc_buf[2], lc_buf[3], 32);

            expand_leaf_vec_x4(&tpl, r_vecs, tids, larr, lseeds);
            for (size_t k = 0; k < 4; k++) {
                if (leaf != hiddens[k]) {
                    uint32_t coeff = ct_sub251(dj_vals[k], (uint8_t)(leaf + 1U));
                    polaron_leaf_acc_verify(q_acc[k], r_vecs[k], coeff, VEC_LEN);
                }
            }
        }

        uint8_t tcoms[4][32];
        sha3_256_x4_final(tcoms[0], tcoms[1], tcoms[2], tcoms[3], &tctx4);

        for (size_t k = 0; k < 4; k++) {
            uint8_t j = tids[k];
            uint8_t dj_val = dj_vals[k];
            sha3_256_absorb(&h_com_ctx, tcoms[k], 32);

            if (j == 0) {
                for (size_t i = 0; i < VEC_LEN; i++) {
                    Q_aligned[0][i] = ct_mod251_u32(q_acc[k][i]);
                }
            } else {
                const uint8_t *da = deltas_align + (size_t)(j - 1) * VEC_LEN;
                for (size_t i = 0; i < VEC_LEN; i++) {
                    Q_aligned[j][i] = ct_mod251_u32(q_acc[k][i] + (uint32_t)dj_val * (uint32_t)da[i]);
                }
            }

            uint8_t hq[PAD_LEN];
            apply_h_chk(hq, H_prime, Q_aligned[j]);
            for (size_t r = 0; r < PAD_LEN; r++) {
                uint32_t term = ct_mod251_u32((uint32_t)dj_val * (uint32_t)u_tilde[r]);
                V_tilde_rec[j][r] = ct_sub251(hq[r], (uint8_t)term);
            }
        }
    }

    /* Tree 16: intra-tree 4-way batching */
    {
        const uint8_t j = 16U;
        const uint8_t tids_16[4] = { j, j, j, j };
        const uint8_t *path = sig + off; off += TREE_DEPTH * 16;
        const uint8_t *hidden_lc = sig + off; off += 32;

        uint8_t dj_val = delta_chal[j];
        uint8_t hidden = (uint8_t)(dj_val - 1U);

        memset(populated4[0], 0, 512);
        uint16_t cur = 256U + (uint16_t)hidden;
        for (size_t lvl = 0; lvl < TREE_DEPTH; lvl++) {
            uint16_t sib = cur ^ 1U;
            memcpy(nodes4[0][sib], path + lvl * 16, 16);
            populated4[0][sib] = 1;
            cur >>= 1;
        }
        for (uint16_t depth = 1; depth < 8U; depth++) {
            uint16_t start = (uint16_t)(1U << depth);
            uint16_t end   = (uint16_t)(start << 1);
            uint16_t q_idx[128];
            size_t q_len = 0;
            for (uint16_t idx = start; idx < end; idx++) {
                if (populated4[0][idx]) {
                    q_idx[q_len++] = idx;
                }
            }
            size_t q = 0;
            for (; q + 4U <= q_len; q += 4U) {
                uint16_t idxs[4] = { q_idx[q], q_idx[q + 1], q_idx[q + 2], q_idx[q + 3] };
                uint8_t *lefts[4] = {
                    nodes4[0][2U * idxs[0]], nodes4[0][2U * idxs[1]],
                    nodes4[0][2U * idxs[2]], nodes4[0][2U * idxs[3]]
                };
                uint8_t *rights[4] = {
                    nodes4[0][2U * idxs[0] + 1U], nodes4[0][2U * idxs[1] + 1U],
                    nodes4[0][2U * idxs[2] + 1U], nodes4[0][2U * idxs[3] + 1U]
                };
                const uint8_t *parents[4] = {
                    nodes4[0][idxs[0]], nodes4[0][idxs[1]],
                    nodes4[0][idxs[2]], nodes4[0][idxs[3]]
                };
                for (size_t m = 0; m < 4; m++) {
                    populated4[0][2U * idxs[m]] = 1;
                    populated4[0][2U * idxs[m] + 1U] = 1;
                }
                ggm_expand_node_x4(&tpl, lefts, rights, parents, tids_16, idxs);
            }
            for (; q < q_len; q++) {
                uint16_t idx = q_idx[q];
                ggm_expand_node(
                    nodes4[0][2U * idx], nodes4[0][2U * idx + 1U],
                    nodes4[0][idx], sig_salt, j, idx
                );
                populated4[0][2U * idx] = 1;
                populated4[0][2U * idx + 1U] = 1;
            }
        }

        keccak_ctx tctx;
        sha3_256_init(&tctx);
        sha3_256_absorb(&tctx, (const uint8_t *)"POLARON128F-V1-TCOM", 19);
        sha3_256_absorb(&tctx, &j, 1);

        uint32_t q_acc[VEC_LEN] = {0};
        uint8_t lc_buf[4][32];

        for (uint8_t leaf = 0; leaf < 248U; leaf += 4U) {
            uint8_t larr[4] = { leaf, (uint8_t)(leaf + 1U), (uint8_t)(leaf + 2U), (uint8_t)(leaf + 3U) };
            const uint8_t *lseeds[4];
            uint8_t *lc_outs[4] = { lc_buf[0], lc_buf[1], lc_buf[2], lc_buf[3] };
            for (size_t k = 0; k < 4; k++) {
                lseeds[k] = (larr[k] == hidden) ? zero_seed : nodes4[0][256U + larr[k]];
            }
            leaf_commit_x4(&tpl, lc_outs, tids_16, larr, lseeds);
            for (size_t k = 0; k < 4; k++) {
                if (larr[k] == hidden) {
                    memcpy(lc_buf[k], hidden_lc, 32);
                }
                sha3_256_absorb(&tctx, lc_buf[k], 32);
            }
            expand_leaf_vec_x4(&tpl, r_vecs, tids_16, larr, lseeds);
            for (size_t k = 0; k < 4; k++) {
                if (larr[k] != hidden) {
                    uint32_t coeff = ct_sub251(dj_val, (uint8_t)(larr[k] + 1U));
                    polaron_leaf_acc_verify(q_acc, r_vecs[k], coeff, VEC_LEN);
                }
            }
        }
        for (uint8_t leaf = 248U; leaf < M_LEAVES; leaf++) {
            if (leaf == hidden) {
                sha3_256_absorb(&tctx, hidden_lc, 32);
                continue;
            }
            const uint8_t *lseed = nodes4[0][256U + leaf];
            leaf_commit(lc_buf[0], sig_salt, j, leaf, lseed);
            sha3_256_absorb(&tctx, lc_buf[0], 32);

            expand_leaf_vec(r_vecs[0], sig_salt, j, leaf, lseed);
            uint32_t coeff = ct_sub251(dj_val, (uint8_t)(leaf + 1U));
            polaron_leaf_acc_verify(q_acc, r_vecs[0], coeff, VEC_LEN);
        }

        uint8_t tcom[32];
        sha3_256_final(tcom, &tctx);
        sha3_256_absorb(&h_com_ctx, tcom, 32);

        const uint8_t *da = deltas_align + (size_t)(j - 1) * VEC_LEN;
        for (size_t i = 0; i < VEC_LEN; i++) {
            Q_aligned[j][i] = ct_mod251_u32(q_acc[i] + (uint32_t)dj_val * (uint32_t)da[i]);
        }

        uint8_t hq[PAD_LEN];
        apply_h_chk(hq, H_prime, Q_aligned[j]);
        for (size_t r = 0; r < PAD_LEN; r++) {
            uint32_t term = ct_mod251_u32((uint32_t)dj_val * (uint32_t)u_tilde[r]);
            V_tilde_rec[j][r] = ct_sub251(hq[r], (uint8_t)term);
        }
    }

    sha3_256_absorb(&h_com_ctx, delta_0, N_SITES);
    sha3_256_absorb(&h_com_ctx, deltas_align, (TAU - 1) * VEC_LEN);
    uint8_t h_com_prime[32];
    sha3_256_final(h_com_prime, &h_com_ctx);
    if (ct_memcmp(h_com_prime, h_com, 32) != 0) return -1;

    uint8_t Q_s_cols[N_SITES][TAU];
    for (size_t i = 0; i < N_SITES; i++) {
        for (size_t j = 0; j < TAU; j++) {
            Q_s_cols[i][j] = ct_mod251_u32(
                (uint32_t)Q_aligned[j][i] + (uint32_t)delta_chal[j] * (uint32_t)delta_0[i]
            );
        }
    }

    uint8_t Q_star[TAU] = {0};
    uint8_t q_star_r[TAU], shifted[TAU];
    for (size_t r = 0; r < TAU; r++) {
        for (size_t j = 0; j < TAU; j++) {
            q_star_r[j] = Q_aligned[j][N_SITES + r];
        }
        k_mul_x_pow(shifted, q_star_r, r);
        k_add(Q_star, Q_star, shifted);
    }

    polaron_crystal crystal;
    crystal_expand(&crystal, crystal_seed);

    uint8_t delta_sq[TAU], quad_term[TAU], lin_raw[TAU], lin_term[TAU];
    k_mul(delta_sq, delta_chal, delta_chal);
    crystal_quad_in_k(quad_term, &crystal, Q_s_cols, gamma_k);
    crystal_linear_in_k(lin_raw, &crystal, Q_s_cols, gamma_k);
    k_mul(lin_term, delta_chal, lin_raw);

    uint8_t gamma_v[TAU] = {0}, gv_term[TAU], const_term[TAU];
    for (size_t k = 0; k < M_DIRS; k++) {
        k_scale_base(gv_term, v_pub[k], gamma_k[k]);
        k_add(gamma_v, gamma_v, gv_term);
    }
    k_mul(const_term, delta_sq, gamma_v);

    uint8_t da1[TAU], A0_prime[TAU];
    k_mul(da1, delta_chal, A1_tilde);
    k_add(A0_prime, quad_term, lin_term);
    k_sub(A0_prime, A0_prime, const_term);
    k_add(A0_prime, A0_prime, Q_star);
    k_sub(A0_prime, A0_prime, da1);

    uint8_t h_eval_prime[32];
    {
        keccak_ctx ectx;
        sha3_256_init(&ectx);
        sha3_256_absorb(&ectx, (const uint8_t *)"POLARON128F-V1-HEVAL", 20);
        sha3_256_absorb(&ectx, h_com, 32);
        sha3_256_absorb(&ectx, u_tilde, PAD_LEN);
        for (size_t j = 0; j < TAU; j++) {
            sha3_256_absorb(&ectx, V_tilde_rec[j], PAD_LEN);
        }
        sha3_256_absorb(&ectx, A1_tilde, TAU);
        sha3_256_absorb(&ectx, A0_prime, TAU);
        sha3_256_final(h_eval_prime, &ectx);
    }

    return (ct_memcmp(h_eval_prime, h_eval, 32) == 0) ? 0 : -1;
}
