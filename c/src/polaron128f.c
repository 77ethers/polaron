/*
 * Polaron-128f Constant-Time Portable C99 Implementation (libpolaron).
 *
 * Security hygiene:
 *   - Zero `% 251` integer divisions (uses branchless 64-bit Barrett reduction).
 *   - Zero secret-dependent branches in F_251 and F_{251^17} arithmetic.
 *   - Constant-time canonical range checks and digest comparisons.
 *   - Explicit volatile memory zeroization for all secret stack buffers.
 *   - Zero dynamic memory allocation (no malloc/free) and zero external deps.
 */

#include "polaron.h"
#include "keccak.h"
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
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

/* Constant-time Barrett reduction mod 251 for any uint32_t x < 2^31. */
static inline uint8_t ct_mod251_u32(uint32_t x) {
    uint32_t q = (uint32_t)(((uint64_t)x * 17111423ULL) >> 32);
    uint32_t r = x - q * 251U;
    uint32_t sub = r - 251U;
    uint32_t mask = -(sub >> 31); /* 0xFFFFFFFF if r < 251 else 0 */
    return (uint8_t)((r & mask) | (sub & ~mask));
}

static inline uint8_t ct_add251(uint8_t a, uint8_t b) {
    uint32_t s = (uint32_t)a + (uint32_t)b;
    uint32_t sub = s - 251U;
    uint32_t mask = -(sub >> 31);
    return (uint8_t)((s & mask) | (sub & ~mask));
}

static inline uint8_t ct_sub251(uint8_t a, uint8_t b) {
    uint32_t d = (uint32_t)a + 251U - (uint32_t)b;
    uint32_t sub = d - 251U;
    uint32_t mask = -(sub >> 31);
    return (uint8_t)((d & mask) | (sub & ~mask));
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

/* Streaming SHAKE256 rejection sampler: outputs `count` bytes in [0, bound-1]. */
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
    size_t produced = 0;
    while (produced < count) {
        shake256_squeeze(block, sizeof(block), &ctx);
        for (size_t i = 0; i < sizeof(block) && produced < count; i++) {
            if (block[i] < bound) {
                out[produced++] = block[i];
            }
        }
    }
    polaron_zeroize(block, sizeof(block));
    polaron_zeroize(&ctx, sizeof(ctx));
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
    /* Reduce mod X^17 + X + 14 => X^(17+k) = 250*X^(1+k) + 237*X^k (mod 251) */
    for (size_t i = 2 * TAU - 2; i >= TAU; i--) {
        uint32_t coef = ct_mod251_u32(tmp[i]);
        size_t k = i - TAU;
        tmp[k + 1] += F_NEG_1 * coef;
        tmp[k]     += F_NEG_C * coef;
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
    sample_fq_xof(&c->H[0][0], M_DIRS * N_SITES,   (uint8_t)Q, "POLARON128F-V1-H", crystal_seed, 32, NULL, 0, NULL, 0);
    sample_fq_xof(&c->J[0][0], M_DIRS * NUM_PAIRS, (uint8_t)Q, "POLARON128F-V1-J", crystal_seed, 32, NULL, 0, NULL, 0);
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
        uint32_t acc = 0;
        for (size_t i = 0; i < N_SITES; i++) {
            acc += (uint32_t)c->H[k][i] * (uint32_t)s[i];
        }
        for (size_t idx = 0; idx < NUM_PAIRS; idx++) {
            acc += (uint32_t)c->J[k][idx] * (uint32_t)pairs[idx];
        }
        out[k] = ct_mod251_u32(acc);
    }
    polaron_zeroize(pairs, sizeof(pairs));
}

static void crystal_polar_and_lin(
    uint8_t out[M_DIRS],
    const polaron_crystal *c,
    const uint8_t x[N_SITES],
    const uint8_t y[N_SITES]
) {
    uint8_t bpairs[NUM_PAIRS];
    size_t p = 0;
    for (size_t i = 0; i < N_SITES; i++) {
        uint32_t xi = x[i], yi = y[i];
        bpairs[p++] = ct_mod251_u32(2U * xi * yi);
        for (size_t j = i + 1; j < N_SITES; j++) {
            bpairs[p++] = ct_mod251_u32(xi * (uint32_t)y[j] + (uint32_t)x[j] * yi);
        }
    }
    for (size_t k = 0; k < M_DIRS; k++) {
        uint32_t acc = 0;
        for (size_t i = 0; i < N_SITES; i++) {
            acc += (uint32_t)c->H[k][i] * (uint32_t)x[i];
        }
        for (size_t idx = 0; idx < NUM_PAIRS; idx++) {
            acc += (uint32_t)c->J[k][idx] * (uint32_t)bpairs[idx];
        }
        out[k] = ct_mod251_u32(acc);
    }
    polaron_zeroize(bpairs, sizeof(bpairs));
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
    for (size_t k = 0; k < M_DIRS; k++) {
        for (size_t d = 0; d < TAU; d++) {
            uint32_t sum = 0;
            const uint8_t *jk = c->J[k];
            const uint8_t *pd = P_by_deg[d];
            for (size_t idx = 0; idx < NUM_PAIRS; idx++) {
                sum += (uint32_t)jk[idx] * (uint32_t)pd[idx];
            }
            qk[d] = ct_mod251_u32(sum);
        }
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
    for (size_t k = 0; k < M_DIRS; k++) {
        for (size_t d = 0; d < TAU; d++) {
            uint32_t sum = 0;
            for (size_t i = 0; i < N_SITES; i++) {
                sum += (uint32_t)c->H[k][i] * (uint32_t)W_by_deg[d][i];
            }
            lk[d] = ct_mod251_u32(sum);
        }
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
    uint8_t b1[TAU][M_DIRS];
    for (size_t j = 0; j < TAU; j++) {
        crystal_polar_and_lin(b1[j], c, V_trees[j], s);
    }
    uint8_t acc[TAU] = {0};
    uint8_t elem[TAU], term[TAU];
    for (size_t k = 0; k < M_DIRS; k++) {
        for (size_t j = 0; j < TAU; j++) {
            elem[j] = b1[j][k];
        }
        k_mul(term, gamma_k[k], elem);
        k_add(acc, acc, term);
    }
    memcpy(out, acc, TAU);
    polaron_zeroize(b1, sizeof(b1));
}

/* =========================================================================
 * Depth-8 GGM Binary Seed Tree & Universal Hash Helpers
 * ========================================================================= */

static void ggm_expand_node(
    uint8_t left[16],
    uint8_t right[16],
    const uint8_t node[16],
    const uint8_t sig_salt[32],
    uint8_t tree_id,
    uint16_t node_idx
) {
    uint8_t meta[3] = {
        tree_id,
        (uint8_t)(node_idx & 0xFFU),
        (uint8_t)((node_idx >> 8) & 0xFFU)
    };
    uint8_t buf[32];
    keccak_ctx ctx;
    shake256_init(&ctx);
    shake256_absorb(&ctx, (const uint8_t *)"POLARON128F-V1-GGM", 18);
    shake256_absorb(&ctx, sig_salt, 32);
    shake256_absorb(&ctx, meta, 3);
    shake256_absorb(&ctx, node, 16);
    shake256_finalize(&ctx);
    shake256_squeeze(buf, 32, &ctx);
    memcpy(left, buf, 16);
    memcpy(right, buf + 16, 16);
    polaron_zeroize(buf, sizeof(buf));
    polaron_zeroize(&ctx, sizeof(ctx));
}

static void leaf_commit(
    uint8_t out[32],
    const uint8_t sig_salt[32],
    uint8_t tree_id,
    uint8_t leaf_0idx,
    const uint8_t lseed[16]
) {
    uint8_t ids[2] = { tree_id, leaf_0idx };
    keccak_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_absorb(&ctx, (const uint8_t *)"POLARON128F-V1-LC", 17);
    sha3_256_absorb(&ctx, sig_salt, 32);
    sha3_256_absorb(&ctx, ids, 2);
    sha3_256_absorb(&ctx, lseed, 16);
    sha3_256_final(out, &ctx);
    polaron_zeroize(&ctx, sizeof(ctx));
}

static void expand_leaf_vec(
    uint8_t out[VEC_LEN],
    const uint8_t sig_salt[32],
    uint8_t tree_id,
    uint8_t leaf_0idx,
    const uint8_t lseed[16]
) {
    uint8_t ids[2] = { tree_id, leaf_0idx };
    sample_fq_xof(out, VEC_LEN, (uint8_t)Q, "POLARON128F-V1-LV", sig_salt, 32, ids, 2, lseed, 16);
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
        uint32_t acc = vec[MAIN_LEN + r];
        for (size_t c = 0; c < MAIN_LEN; c++) {
            acc += (uint32_t)H_prime[r][c] * (uint32_t)vec[c];
        }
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

    sample_fq_xof(s, N_SITES, (uint8_t)Q, "POLARON128F-V1-SK", sk_seed, 32, NULL, 0, NULL, 0);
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
    uint8_t crystal_seed[32];
    uint8_t s[N_SITES];
    polaron_crystal crystal;

    memcpy(sk_seed, seed, POLARON128F_SK_BYTES);
    expand_sk_internal(crystal_seed, s, &crystal, pk, sk_seed);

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

    uint8_t crystal_seed[32];
    uint8_t s[N_SITES];
    uint8_t pk[POLARON128F_PK_BYTES];
    polaron_crystal crystal;
    expand_sk_internal(crystal_seed, s, &crystal, pk, sk_seed);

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
        sha3_256_absorb(&ctx, sk_seed, 32);
        sha3_256_absorb(&ctx, opt_rand, 32);
        sha3_256_absorb(&ctx, msg_hash, 32);
        sha3_256_final(sig_salt, &ctx);
        polaron_zeroize(&ctx, sizeof(ctx));
    }

    uint8_t trees_nodes[TAU][512][16];
    uint8_t trees_lc[TAU][M_LEAVES][32];
    uint8_t u_trees[TAU][VEC_LEN];
    uint8_t V_trees[TAU][VEC_LEN];

    keccak_ctx h_com_ctx;
    sha3_256_init(&h_com_ctx);
    sha3_256_absorb(&h_com_ctx, (const uint8_t *)"POLARON128F-V1-HCOM", 19);
    sha3_256_absorb(&h_com_ctx, sig_salt, 32);
    sha3_256_absorb(&h_com_ctx, pk, POLARON128F_PK_BYTES);
    sha3_256_absorb(&h_com_ctx, msg_hash, 32);

    for (uint8_t j = 0; j < TAU; j++) {
        /* Root seed for tree j */
        keccak_ctx rctx;
        shake256_init(&rctx);
        shake256_absorb(&rctx, (const uint8_t *)"POLARON128F-V1-ROOT", 19);
        shake256_absorb(&rctx, sk_seed, 32);
        shake256_absorb(&rctx, sig_salt, 32);
        shake256_absorb(&rctx, &j, 1);
        shake256_finalize(&rctx);
        shake256_squeeze(trees_nodes[j][1], 16, &rctx);
        polaron_zeroize(&rctx, sizeof(rctx));

        for (uint16_t idx = 1; idx < 256U; idx++) {
            ggm_expand_node(
                trees_nodes[j][2U * idx],
                trees_nodes[j][2U * idx + 1U],
                trees_nodes[j][idx],
                sig_salt, j, idx
            );
        }

        uint32_t u_acc[VEC_LEN] = {0};
        uint32_t v_acc[VEC_LEN] = {0};

        keccak_ctx tctx;
        sha3_256_init(&tctx);
        sha3_256_absorb(&tctx, (const uint8_t *)"POLARON128F-V1-TCOM", 19);
        sha3_256_absorb(&tctx, &j, 1);

        uint8_t r_vec[VEC_LEN];
        for (uint8_t leaf = 0; leaf < M_LEAVES; leaf++) {
            const uint8_t *lseed = trees_nodes[j][256U + leaf];
            leaf_commit(trees_lc[j][leaf], sig_salt, j, leaf, lseed);
            sha3_256_absorb(&tctx, trees_lc[j][leaf], 32);

            expand_leaf_vec(r_vec, sig_salt, j, leaf, lseed);
            uint32_t neg_p = 251U - ((uint32_t)leaf + 1U); /* -p mod 251 */
            for (size_t i = 0; i < VEC_LEN; i++) {
                uint32_t rv = r_vec[i];
                u_acc[i] += rv;
                v_acc[i] += neg_p * rv;
            }
        }
        polaron_zeroize(r_vec, sizeof(r_vec));

        uint8_t tcom[32];
        sha3_256_final(tcom, &tctx);
        sha3_256_absorb(&h_com_ctx, tcom, 32);

        for (size_t i = 0; i < VEC_LEN; i++) {
            u_trees[j][i] = ct_mod251_u32(u_acc[i]);
            V_trees[j][i] = ct_mod251_u32(v_acc[i]);
        }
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

    /* Pass 2: Challenge 1 */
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

    /* Pass 4: Challenge 2 (Delta in {1..250}^17) */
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

    uint8_t nodes[512][16];
    uint8_t populated[512];
    uint8_t r_vec[VEC_LEN];

    for (uint8_t j = 0; j < TAU; j++) {
        const uint8_t *path = sig + off; off += TREE_DEPTH * 16;
        const uint8_t *hidden_lc = sig + off; off += 32;

        uint8_t dj_val = delta_chal[j];
        uint8_t hidden = (uint8_t)(dj_val - 1U);

        memset(populated, 0, sizeof(populated));
        uint16_t cur = 256U + (uint16_t)hidden;
        for (size_t lvl = 0; lvl < TREE_DEPTH; lvl++) {
            uint16_t sib = cur ^ 1U;
            memcpy(nodes[sib], path + lvl * 16, 16);
            populated[sib] = 1;
            cur >>= 1;
        }
        for (uint16_t idx = 1; idx < 256U; idx++) {
            if (populated[idx]) {
                ggm_expand_node(
                    nodes[2U * idx],
                    nodes[2U * idx + 1U],
                    nodes[idx],
                    sig_salt, j, idx
                );
                populated[2U * idx] = 1;
                populated[2U * idx + 1U] = 1;
            }
        }

        keccak_ctx tctx;
        sha3_256_init(&tctx);
        sha3_256_absorb(&tctx, (const uint8_t *)"POLARON128F-V1-TCOM", 19);
        sha3_256_absorb(&tctx, &j, 1);

        uint32_t q_acc[VEC_LEN] = {0};
        uint8_t lc[32];
        for (uint8_t leaf = 0; leaf < M_LEAVES; leaf++) {
            if (leaf == hidden) {
                sha3_256_absorb(&tctx, hidden_lc, 32);
                continue;
            }
            const uint8_t *lseed = nodes[256U + leaf];
            leaf_commit(lc, sig_salt, j, leaf, lseed);
            sha3_256_absorb(&tctx, lc, 32);

            expand_leaf_vec(r_vec, sig_salt, j, leaf, lseed);
            uint32_t coeff = ct_sub251(dj_val, (uint8_t)(leaf + 1U));
            for (size_t i = 0; i < VEC_LEN; i++) {
                q_acc[i] += coeff * (uint32_t)r_vec[i];
            }
        }

        uint8_t tcom[32];
        sha3_256_final(tcom, &tctx);
        sha3_256_absorb(&h_com_ctx, tcom, 32);

        if (j == 0) {
            for (size_t i = 0; i < VEC_LEN; i++) {
                Q_aligned[0][i] = ct_mod251_u32(q_acc[i]);
            }
        } else {
            const uint8_t *da = deltas_align + (size_t)(j - 1) * VEC_LEN;
            for (size_t i = 0; i < VEC_LEN; i++) {
                Q_aligned[j][i] = ct_mod251_u32(q_acc[i] + (uint32_t)dj_val * (uint32_t)da[i]);
            }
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
