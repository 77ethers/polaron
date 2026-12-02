/*
 * Polaron-128s Constant-Time C99 Implementation (libpolaron) with runtime
 * AES-NI + PCLMULQDQ + AVX2 acceleration and portable C99 fallbacks.
 *
 * Implements SPEC.md Section 4 (v0.2):
 *   - Pauli-exclusion F_2 crystal (N = 256 sites, M = 256 axes, zero rejection sampling)
 *   - Extension field GF(2^136) = F_2[X] / (X^136 + X^5 + X^3 + X^2 + 1)
 *   - Fixed-key AES-128 Matyas-Meyer-Oseas (MMO) GGM tree & leaf PRG
 *   - Streaming axis-packed AES-128-CTR crystal expansion (< 8 KB L1 row buffer)
 *   - SK = 32 B, PK = 64 B, Sig = 3,955 B (134.4-bit one-shot soundness)
 *
 * Security hygiene:
 *   - Zero secret-dependent branches or secret-dependent memory lookups.
 *   - Constant-time digest comparison and explicit volatile zeroization.
 *   - Zero dynamic memory allocation (no malloc/free) and zero external deps.
 */

#include "polaron.h"
#include "cpu_features.h"
#include "keccak.h"
#include "keccak_x4.h"
#include "aes128.h"
#include "gf2_136.h"
#include "ct_verify.h"
#include <string.h>

#define S_N_SITES   256U
#define S_M_DIRS    256U
#define S_N_BYTES   32U
#define S_M_BYTES   32U
#define S_NUM_PAIRS 32640U

#define S_TAU        17U
#define S_TREE_DEPTH 8U
#define S_M_LEAVES   256U
#define S_EXT_BITS   136U
#define S_EXT_BYTES  17U
#define S_PAD_BITS   144U
#define S_PAD_BYTES  18U
#define S_MAIN_BITS  392U
#define S_MAIN_BYTES 49U
#define S_VEC_BITS   536U
#define S_VEC_BYTES  67U
#define S_VEC_WORDS  9U    /* ceil(67 / 8) = 9 uint64_t words (72 B, top 5 B = 0) */

#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
void polaron128s_combine_gamma_avx2(
    gf2_136 *out,
    const uint8_t *rows_32b,
    size_t nrows,
    uint64_t t8[32][256][4]
);
#endif

/* =========================================================================
 * Endian, Bit & Constant-Time Helpers
 * ========================================================================= */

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

static inline void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static int ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (int)diff;
}

static inline uint64_t get_bit_mask(const uint8_t *buf, size_t bit_idx) {
    uint64_t bit = ((uint64_t)buf[bit_idx >> 3] >> (bit_idx & 7U)) & 1ULL;
    return polaron_ct_barrier_u64(0ULL - bit);
}

static inline void unpack_vec67(uint64_t out[S_VEC_WORDS], const uint8_t in[S_VEC_BYTES]) {
    for (size_t w = 0; w < 8U; w++) {
        out[w] = load64_le(in + w * 8U);
    }
    out[8] = ((uint64_t)in[64]) | ((uint64_t)in[65] << 8) | ((uint64_t)in[66] << 16);
}

static inline void pack_vec67(uint8_t out[S_VEC_BYTES], const uint64_t in[S_VEC_WORDS]) {
    for (size_t w = 0; w < 8U; w++) {
        store64_le(out + w * 8U, in[w]);
    }
    out[64] = (uint8_t)(in[8]);
    out[65] = (uint8_t)(in[8] >> 8);
    out[66] = (uint8_t)(in[8] >> 16);
}

static inline uint64_t parity64(uint64_t x) {
    x ^= x >> 32;
    x ^= x >> 16;
    x ^= x >> 8;
    x ^= x >> 4;
    x ^= x >> 2;
    x ^= x >> 1;
    return x & 1ULL;
}

/* =========================================================================
 * Fixed-Key AES-128 MMO Tweakable PRG (4-Way Batched)
 * ========================================================================= */

static void mmo_x4(
    const aes128_ctx *ctx,
    uint8_t out[64],
    const uint8_t *seeds[4],
    const uint8_t dom[4],
    const uint8_t tid[4],
    const uint16_t idx[4]
) {
    uint8_t in[64];
    for (size_t k = 0; k < 4; k++) {
        uint8_t *dst = in + k * 16U;
        memcpy(dst, seeds[k], 16);
        dst[0] ^= dom[k];
        dst[1] ^= tid[k];
        dst[2] ^= (uint8_t)(idx[k] & 0xFFU);
        dst[3] ^= (uint8_t)((idx[k] >> 8) & 0xFFU);
    }
    aes128_ecb_encrypt_x4(ctx, out, in);
    for (size_t i = 0; i < 64; i++) {
        out[i] ^= in[i];
    }
}

static void mmo_1(
    const aes128_ctx *ctx,
    uint8_t out[16],
    const uint8_t seed[16],
    uint8_t dom,
    uint8_t tid,
    uint16_t idx
) {
    uint8_t in[16];
    memcpy(in, seed, 16);
    in[0] ^= dom;
    in[1] ^= tid;
    in[2] ^= (uint8_t)(idx & 0xFFU);
    in[3] ^= (uint8_t)((idx >> 8) & 0xFFU);
    aes128_ecb_encrypt(ctx, out, in);
    for (size_t i = 0; i < 16; i++) {
        out[i] ^= in[i];
    }
}

/* Expand 4 leaves' commitments (32 B each) and 67-byte vectors (as 9 uint64_t words). */
static void expand_leaves_x4(
    const aes128_ctx *ctx,
    uint8_t *lc_outs[4],
    uint64_t r_vecs[4][S_VEC_WORDS],
    const uint8_t *lseeds[4],
    const uint8_t tids[4],
    const uint8_t leaves[4]
) {
    uint16_t idxs[4] = { leaves[0], leaves[1], leaves[2], leaves[3] };
    uint8_t blk[64];
    uint8_t raw[4][80];

    static const uint8_t dom2[4] = { 0x02, 0x02, 0x02, 0x02 };
    static const uint8_t dom3[4] = { 0x03, 0x03, 0x03, 0x03 };
    mmo_x4(ctx, blk, lseeds, dom2, tids, idxs);
    for (size_t k = 0; k < 4; k++) memcpy(lc_outs[k], blk + k * 16U, 16);

    mmo_x4(ctx, blk, lseeds, dom3, tids, idxs);
    for (size_t k = 0; k < 4; k++) memcpy(lc_outs[k] + 16, blk + k * 16U, 16);

    for (uint8_t c = 0; c < 5; c++) {
        uint8_t d = (uint8_t)(0x04U + c);
        uint8_t domc[4] = { d, d, d, d };
        mmo_x4(ctx, blk, lseeds, domc, tids, idxs);
        for (size_t k = 0; k < 4; k++) {
            memcpy(raw[k] + c * 16U, blk + k * 16U, 16);
        }
    }
    for (size_t k = 0; k < 4; k++) {
        unpack_vec67(r_vecs[k], raw[k]);
    }
}

/* =========================================================================
 * Streaming Pauli Crystal Expansion & Public Four-Russians Gamma Combiner
 * ========================================================================= */

static void expand_crystal_ciphers(
    aes128_ctx *aes_h,
    aes128_ctx *aes_j,
    const uint8_t crystal_seed[32]
) {
    uint8_t key[16];
    keccak_ctx ctx;

    shake256_init(&ctx);
    shake256_absorb(&ctx, (const uint8_t *)"POLARON128S-V1-HK", 17);
    shake256_absorb(&ctx, crystal_seed, 32);
    shake256_finalize(&ctx);
    shake256_squeeze(key, 16, &ctx);
    aes128_init(aes_h, key);

    shake256_init(&ctx);
    shake256_absorb(&ctx, (const uint8_t *)"POLARON128S-V1-JK", 17);
    shake256_absorb(&ctx, crystal_seed, 32);
    shake256_finalize(&ctx);
    shake256_squeeze(key, 16, &ctx);
    aes128_init(aes_j, key);
}

/* Constant-time streaming Pauli conductivity G(s) using < 8.2 KB stack buffer. */
static void crystal_conductivity_128s(
    uint8_t v_out[S_M_BYTES],
    const uint8_t crystal_seed[32],
    const uint8_t s_bytes[S_N_BYTES]
) {
    aes128_ctx aes_h, aes_j;
    expand_crystal_ciphers(&aes_h, &aes_j, crystal_seed);

    uint8_t row_buf[S_N_SITES * S_M_BYTES]; /* 8,192 B (L1 cache) */
    uint8_t iv[16] = {0};
    uint64_t v_acc[4] = {0, 0, 0, 0};

    /* Linear part: H[0..255] */
    aes128_ctr_prg(&aes_h, iv, row_buf, S_N_SITES * S_M_BYTES);
    for (size_t i = 0; i < S_N_SITES; i++) {
        uint64_t m = get_bit_mask(s_bytes, i);
        const uint8_t *hi = row_buf + i * S_M_BYTES;
        v_acc[0] ^= load64_le(hi + 0)  & m;
        v_acc[1] ^= load64_le(hi + 8)  & m;
        v_acc[2] ^= load64_le(hi + 16) & m;
        v_acc[3] ^= load64_le(hi + 24) & m;
    }

    /* Quadratic part: stream J row-by-row (pair p uses AES blocks 2*p, 2*p+1) */
    uint32_t j_ctr = 0;
    for (size_t i = 0; i < S_N_SITES - 1U; i++) {
        size_t row_pairs = (S_N_SITES - 1U) - i;
        store32_le(iv, j_ctr);
        aes128_ctr_prg(&aes_j, iv, row_buf, row_pairs * S_M_BYTES);
        j_ctr += (uint32_t)(row_pairs * 2U);

        uint64_t mi = get_bit_mask(s_bytes, i);
        for (size_t d = 0; d < row_pairs; d++) {
            uint64_t m = mi & get_bit_mask(s_bytes, i + 1U + d);
            const uint8_t *jp = row_buf + d * S_M_BYTES;
            v_acc[0] ^= load64_le(jp + 0)  & m;
            v_acc[1] ^= load64_le(jp + 8)  & m;
            v_acc[2] ^= load64_le(jp + 16) & m;
            v_acc[3] ^= load64_le(jp + 24) & m;
        }
    }

    for (size_t w = 0; w < 4; w++) {
        store64_le(v_out + w * 8U, v_acc[w]);
    }
    polaron_zeroize(v_acc, sizeof(v_acc));
}

/* Build L2-resident 8-bit Four-Russians table over PUBLIC gamma_k[256]. */
static void build_gamma_t8(uint64_t t8[32][256][4], const gf2_136 gamma_k[S_M_DIRS]) {
    for (size_t byte_idx = 0; byte_idx < 32; byte_idx++) {
        t8[byte_idx][0][0] = 0; t8[byte_idx][0][1] = 0;
        t8[byte_idx][0][2] = 0; t8[byte_idx][0][3] = 0;
        for (size_t b = 0; b < 8; b++) {
            gf2_136 g = gamma_k[byte_idx * 8U + b];
            size_t step = (size_t)1U << b;
            for (size_t m = 0; m < step; m++) {
                t8[byte_idx][m | step][0] = t8[byte_idx][m][0] ^ g.lo;
                t8[byte_idx][m | step][1] = t8[byte_idx][m][1] ^ g.mid;
                t8[byte_idx][m | step][2] = t8[byte_idx][m][2] ^ g.hi;
                t8[byte_idx][m | step][3] = 0;
            }
        }
    }
}

static void combine_gamma_rows(
    gf2_136 *out,
    const uint8_t *rows_32b,
    size_t nrows,
    uint64_t t8[32][256][4]
) {
#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (polaron_cpu_features() & POLARON_CPU_AVX2) {
        polaron128s_combine_gamma_avx2(out, rows_32b, nrows, t8);
        return;
    }
#endif
    for (size_t r = 0; r < nrows; r++) {
        const uint8_t *p = rows_32b + r * 32U;
        uint64_t lo = 0, mid = 0, hi = 0;
        for (size_t i = 0; i < 32; i++) {
            const uint64_t *e = t8[i][p[i]];
            lo  ^= e[0];
            mid ^= e[1];
            hi  ^= e[2];
        }
        out[r].lo  = lo;
        out[r].mid = mid;
        out[r].hi  = hi;
    }
}

/* =========================================================================
 * Challenges, Consistency Check & GF(2^136) Bit-Plane Extraction
 * ========================================================================= */

static void derive_ch1_128s(
    uint64_t H_prime[S_PAD_BITS][7],
    gf2_136 gamma_k[S_M_DIRS],
    const uint8_t h_com[32],
    const uint8_t msg_hash[32],
    const uint8_t pk[POLARON128S_PK_BYTES]
) {
    uint8_t raw[S_PAD_BITS * S_MAIN_BYTES + S_M_DIRS * S_EXT_BYTES];
    keccak_ctx ctx;
    shake256_init(&ctx);
    shake256_absorb(&ctx, (const uint8_t *)"POLARON128S-V1-CH1", 18);
    shake256_absorb(&ctx, h_com, 32);
    shake256_absorb(&ctx, msg_hash, 32);
    shake256_absorb(&ctx, pk, POLARON128S_PK_BYTES);
    shake256_finalize(&ctx);
    shake256_squeeze(raw, sizeof(raw), &ctx);

    size_t off = 0;
    for (size_t r = 0; r < S_PAD_BITS; r++) {
        for (size_t w = 0; w < 6U; w++) {
            H_prime[r][w] = load64_le(raw + off + w * 8U);
        }
        H_prime[r][6] = (uint64_t)raw[off + 48U];
        off += S_MAIN_BYTES;
    }
    for (size_t k = 0; k < S_M_DIRS; k++) {
        gamma_k[k] = gf2_136_from_bytes(raw + off);
        off += S_EXT_BYTES;
    }
}

static void apply_h_chk_128s(
    uint8_t out[S_PAD_BYTES],
    uint64_t H_prime[S_PAD_BITS][7],
    const uint64_t vec[S_VEC_WORDS]
) {
    uint64_t pad0 = (vec[6] >> 8) | (vec[7] << 56);
    uint64_t pad1 = (vec[7] >> 8) | (vec[8] << 56);
    uint64_t pad2 = (vec[8] >> 8) & 0xFFFFULL;

    uint64_t res[3] = { pad0, pad1, pad2 };
    uint64_t v0 = vec[0], v1 = vec[1], v2 = vec[2], v3 = vec[3];
    uint64_t v4 = vec[4], v5 = vec[5], v6 = vec[6];

    for (size_t r = 0; r < S_PAD_BITS; r++) {
        uint64_t x = (H_prime[r][0] & v0) ^ (H_prime[r][1] & v1) ^
                     (H_prime[r][2] & v2) ^ (H_prime[r][3] & v3) ^
                     (H_prime[r][4] & v4) ^ (H_prime[r][5] & v5) ^
                     (H_prime[r][6] & v6);
        res[r >> 6] ^= parity64(x) << (r & 63U);
    }

    store64_le(out + 0, res[0]);
    store64_le(out + 8, res[1]);
    out[16] = (uint8_t)(res[2]);
    out[17] = (uint8_t)(res[2] >> 8);
}

static void derive_delta_128s(
    uint8_t delta_bytes[S_EXT_BYTES],
    const uint8_t h_eval[32],
    const uint8_t msg_hash[32],
    const uint8_t pk[POLARON128S_PK_BYTES]
) {
    keccak_ctx ctx;
    shake256_init(&ctx);
    shake256_absorb(&ctx, (const uint8_t *)"POLARON128S-V1-DELTA", 20);
    shake256_absorb(&ctx, h_eval, 32);
    shake256_absorb(&ctx, msg_hash, 32);
    shake256_absorb(&ctx, pk, POLARON128S_PK_BYTES);
    shake256_finalize(&ctx);
    shake256_squeeze(delta_bytes, S_EXT_BYTES, &ctx);
}

static gf2_136 compute_star_from_planes(uint64_t planes[S_EXT_BITS][S_VEC_WORDS]) {
    gf2_136 star = { 0, 0, 0 };
    for (size_t r = 0; r < S_EXT_BITS; r++) {
        size_t w_idx = 4U + (r >> 6);
        unsigned int b_pos = (unsigned int)(r & 63U);

        uint64_t lo = 0, mid = 0, hi = 0;
        for (size_t t = 0; t < 64U; t++) {
            lo |= ((planes[t][w_idx] >> b_pos) & 1ULL) << t;
        }
        for (size_t t = 0; t < 64U; t++) {
            mid |= ((planes[64U + t][w_idx] >> b_pos) & 1ULL) << t;
        }
        for (size_t t = 0; t < 8U; t++) {
            hi |= ((planes[128U + t][w_idx] >> b_pos) & 1ULL) << t;
        }

        gf2_136 elem = { lo, mid, hi };
        gf2_136 xpow = { 0, 0, 0 };
        if (r < 64U)       xpow.lo  = 1ULL << r;
        else if (r < 128U) xpow.mid = 1ULL << (r - 64U);
        else               xpow.hi  = 1ULL << (r - 128U);

        star = gf2_136_add(star, gf2_136_mul(elem, xpow));
    }
    return star;
}

static void expand_sk_128s(
    uint8_t crystal_seed[32],
    uint8_t s_bytes[S_N_BYTES],
    uint8_t pk[POLARON128S_PK_BYTES],
    const uint8_t sk_seed[POLARON128S_SK_BYTES]
) {
    keccak_ctx ctx;
    shake256_init(&ctx);
    shake256_absorb(&ctx, (const uint8_t *)"POLARON128S-V1-CSEED", 20);
    shake256_absorb(&ctx, sk_seed, 32);
    shake256_finalize(&ctx);
    shake256_squeeze(crystal_seed, 32, &ctx);

    shake256_init(&ctx);
    shake256_absorb(&ctx, (const uint8_t *)"POLARON128S-V1-SK", 17);
    shake256_absorb(&ctx, sk_seed, 32);
    shake256_finalize(&ctx);
    shake256_squeeze(s_bytes, S_N_BYTES, &ctx);
    polaron_zeroize(&ctx, sizeof(ctx));

    memcpy(pk, crystal_seed, 32);
    crystal_conductivity_128s(pk + 32, crystal_seed, s_bytes);
}

/* =========================================================================
 * Public API Implementation
 * ========================================================================= */

int polaron128s_keygen_seed(
    uint8_t pk[POLARON128S_PK_BYTES],
    uint8_t sk_seed[POLARON128S_SK_BYTES],
    const uint8_t seed[POLARON128S_SK_BYTES]
) {
    if (!pk || !sk_seed || !seed) return -1;
    uint8_t seed_copy[POLARON128S_SK_BYTES];
    uint8_t crystal_seed[32];
    uint8_t s_bytes[S_N_BYTES];

    memcpy(seed_copy, seed, POLARON128S_SK_BYTES);
    expand_sk_128s(crystal_seed, s_bytes, pk, seed_copy);
    memcpy(sk_seed, seed_copy, POLARON128S_SK_BYTES);

    polaron_zeroize(seed_copy, sizeof(seed_copy));
    polaron_zeroize(s_bytes, sizeof(s_bytes));
    return 0;
}

int polaron128s_sign_hedged(
    uint8_t sig[POLARON128S_SIG_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t sk_seed[POLARON128S_SK_BYTES],
    const uint8_t opt_rand[32]
) {
    if (!sig || (!msg && msg_len > 0) || !sk_seed || !opt_rand) return -1;

    uint8_t sk_copy[POLARON128S_SK_BYTES];
    uint8_t rand_copy[32];
    memcpy(sk_copy, sk_seed, sizeof(sk_copy));
    memcpy(rand_copy, opt_rand, sizeof(rand_copy));

    uint8_t crystal_seed[32];
    uint8_t s_bytes[S_N_BYTES];
    uint8_t pk[POLARON128S_PK_BYTES];
    expand_sk_128s(crystal_seed, s_bytes, pk, sk_copy);

    uint8_t msg_hash[32], sig_salt[32], ggm_key_full[32];
    {
        keccak_ctx ctx;
        sha3_256_init(&ctx);
        sha3_256_absorb(&ctx, (const uint8_t *)"POLARON128S-V1-MSG", 18);
        if (msg_len) sha3_256_absorb(&ctx, msg, msg_len);
        sha3_256_final(msg_hash, &ctx);

        sha3_256_init(&ctx);
        sha3_256_absorb(&ctx, (const uint8_t *)"POLARON128S-V1-SALT", 19);
        sha3_256_absorb(&ctx, sk_copy, 32);
        sha3_256_absorb(&ctx, rand_copy, 32);
        sha3_256_absorb(&ctx, msg_hash, 32);
        sha3_256_final(sig_salt, &ctx);

        sha3_256_init(&ctx);
        sha3_256_absorb(&ctx, (const uint8_t *)"POLARON128S-V1-GGMK", 19);
        sha3_256_absorb(&ctx, sig_salt, 32);
        sha3_256_final(ggm_key_full, &ctx);
        polaron_zeroize(&ctx, sizeof(ctx));
    }

    aes128_ctx aes_ggm;
    aes128_init(&aes_ggm, ggm_key_full);

    uint8_t trees_nodes[S_TAU][512][16];
    uint8_t trees_lc[S_TAU][S_M_LEAVES][32];
    uint64_t u_trees[S_TAU][S_VEC_WORDS];
    uint64_t V_planes[S_EXT_BITS][S_VEC_WORDS];
    memset(u_trees, 0, sizeof(u_trees));
    memset(V_planes, 0, sizeof(V_planes));

    keccak_ctx h_com_ctx;
    sha3_256_init(&h_com_ctx);
    sha3_256_absorb(&h_com_ctx, (const uint8_t *)"POLARON128S-V1-HCOM", 19);
    sha3_256_absorb(&h_com_ctx, sig_salt, 32);
    sha3_256_absorb(&h_com_ctx, pk, POLARON128S_PK_BYTES);
    sha3_256_absorb(&h_com_ctx, msg_hash, 32);

    static const uint8_t dom0[4] = { 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t dom1[4] = { 0x01, 0x01, 0x01, 0x01 };

    /* Pass 1: Trees 0..15 in 4 batches of 4 parallel trees */
    for (uint8_t base = 0; base < 16U; base += 4U) {
        uint8_t tids[4] = { base, (uint8_t)(base + 1U), (uint8_t)(base + 2U), (uint8_t)(base + 3U) };

        keccak_x4_ctx rctx4;
        shake256_x4_init(&rctx4);
        shake256_x4_absorb_same(&rctx4, (const uint8_t *)"POLARON128S-V1-ROOT", 19);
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

        /* GGM expansion: 255 nodes x 4 trees via 4-way AES-128 MMO */
        uint8_t child_buf[64];
        for (uint16_t idx = 1; idx < 256U; idx++) {
            uint16_t idxs[4] = { idx, idx, idx, idx };
            const uint8_t *parents[4] = {
                trees_nodes[tids[0]][idx], trees_nodes[tids[1]][idx],
                trees_nodes[tids[2]][idx], trees_nodes[tids[3]][idx]
            };
            mmo_x4(&aes_ggm, child_buf, parents, dom0, tids, idxs);
            for (size_t k = 0; k < 4; k++) memcpy(trees_nodes[tids[k]][2U * idx], child_buf + k * 16U, 16);

            mmo_x4(&aes_ggm, child_buf, parents, dom1, tids, idxs);
            for (size_t k = 0; k < 4; k++) memcpy(trees_nodes[tids[k]][2U * idx + 1U], child_buf + k * 16U, 16);
        }

        keccak_x4_ctx tctx4;
        sha3_256_x4_init(&tctx4);
        sha3_256_x4_absorb_same(&tctx4, (const uint8_t *)"POLARON128S-V1-TCOM", 19);
        sha3_256_x4_absorb(&tctx4, &tids[0], &tids[1], &tids[2], &tids[3], 1);

        uint64_t r_vecs[4][S_VEC_WORDS];
        for (size_t leaf = 0; leaf < S_M_LEAVES; leaf++) {
            uint8_t lf = (uint8_t)leaf;
            uint8_t larr[4] = { lf, lf, lf, lf };
            const uint8_t *lseeds[4] = {
                trees_nodes[tids[0]][256U + leaf], trees_nodes[tids[1]][256U + leaf],
                trees_nodes[tids[2]][256U + leaf], trees_nodes[tids[3]][256U + leaf]
            };
            uint8_t *lc_outs[4] = {
                trees_lc[tids[0]][leaf], trees_lc[tids[1]][leaf],
                trees_lc[tids[2]][leaf], trees_lc[tids[3]][leaf]
            };
            expand_leaves_x4(&aes_ggm, lc_outs, r_vecs, lseeds, tids, larr);
            sha3_256_x4_absorb(&tctx4, lc_outs[0], lc_outs[1], lc_outs[2], lc_outs[3], 32);

            for (size_t k = 0; k < 4; k++) {
                uint8_t tid = tids[k];
                for (size_t w = 0; w < S_VEC_WORDS; w++) {
                    u_trees[tid][w] ^= r_vecs[k][w];
                }
                for (size_t b = 0; b < 8U; b++) {
                    uint64_t m = -(uint64_t)((leaf >> b) & 1U);
                    uint64_t *vp = V_planes[(size_t)tid * 8U + b];
                    for (size_t w = 0; w < S_VEC_WORDS; w++) {
                        vp[w] ^= r_vecs[k][w] & m;
                    }
                }
            }
        }
        polaron_zeroize(r_vecs, sizeof(r_vecs));

        uint8_t tcoms[4][32];
        sha3_256_x4_final(tcoms[0], tcoms[1], tcoms[2], tcoms[3], &tctx4);
        polaron_zeroize(&tctx4, sizeof(tctx4));
        for (size_t k = 0; k < 4; k++) {
            sha3_256_absorb(&h_com_ctx, tcoms[k], 32);
        }
    }

    /* Tree 16: intra-tree 4-way AES-128 MMO batching */
    {
        const uint8_t j = 16U;
        const uint8_t tids_16[4] = { j, j, j, j };

        keccak_ctx rctx;
        shake256_init(&rctx);
        shake256_absorb(&rctx, (const uint8_t *)"POLARON128S-V1-ROOT", 19);
        shake256_absorb(&rctx, sk_copy, 32);
        shake256_absorb(&rctx, sig_salt, 32);
        shake256_absorb(&rctx, &j, 1);
        shake256_finalize(&rctx);
        shake256_squeeze(trees_nodes[j][1], 16, &rctx);
        polaron_zeroize(&rctx, sizeof(rctx));

        mmo_1(&aes_ggm, trees_nodes[j][2], trees_nodes[j][1], 0x00, j, 1);
        mmo_1(&aes_ggm, trees_nodes[j][3], trees_nodes[j][1], 0x01, j, 1);
        mmo_1(&aes_ggm, trees_nodes[j][4], trees_nodes[j][2], 0x00, j, 2);
        mmo_1(&aes_ggm, trees_nodes[j][5], trees_nodes[j][2], 0x01, j, 2);
        mmo_1(&aes_ggm, trees_nodes[j][6], trees_nodes[j][3], 0x00, j, 3);
        mmo_1(&aes_ggm, trees_nodes[j][7], trees_nodes[j][3], 0x01, j, 3);

        uint8_t child_buf[64];
        for (uint16_t idx = 4U; idx < 256U; idx += 4U) {
            uint16_t idxs[4] = { idx, (uint16_t)(idx + 1U), (uint16_t)(idx + 2U), (uint16_t)(idx + 3U) };
            const uint8_t *parents[4] = {
                trees_nodes[j][idxs[0]], trees_nodes[j][idxs[1]],
                trees_nodes[j][idxs[2]], trees_nodes[j][idxs[3]]
            };
            mmo_x4(&aes_ggm, child_buf, parents, dom0, tids_16, idxs);
            for (size_t k = 0; k < 4; k++) memcpy(trees_nodes[j][2U * idxs[k]], child_buf + k * 16U, 16);

            mmo_x4(&aes_ggm, child_buf, parents, dom1, tids_16, idxs);
            for (size_t k = 0; k < 4; k++) memcpy(trees_nodes[j][2U * idxs[k] + 1U], child_buf + k * 16U, 16);
        }

        keccak_ctx tctx;
        sha3_256_init(&tctx);
        sha3_256_absorb(&tctx, (const uint8_t *)"POLARON128S-V1-TCOM", 19);
        sha3_256_absorb(&tctx, &j, 1);

        uint64_t r_vecs[4][S_VEC_WORDS];
        for (size_t leaf = 0; leaf < S_M_LEAVES; leaf += 4U) {
            uint8_t larr[4] = {
                (uint8_t)leaf, (uint8_t)(leaf + 1U), (uint8_t)(leaf + 2U), (uint8_t)(leaf + 3U)
            };
            const uint8_t *lseeds[4] = {
                trees_nodes[j][256U + larr[0]], trees_nodes[j][256U + larr[1]],
                trees_nodes[j][256U + larr[2]], trees_nodes[j][256U + larr[3]]
            };
            uint8_t *lc_outs[4] = {
                trees_lc[j][larr[0]], trees_lc[j][larr[1]],
                trees_lc[j][larr[2]], trees_lc[j][larr[3]]
            };
            expand_leaves_x4(&aes_ggm, lc_outs, r_vecs, lseeds, tids_16, larr);
            sha3_256_absorb(&tctx, trees_lc[j][leaf], 4U * 32U);

            for (size_t k = 0; k < 4; k++) {
                size_t lf = larr[k];
                for (size_t w = 0; w < S_VEC_WORDS; w++) {
                    u_trees[j][w] ^= r_vecs[k][w];
                }
                for (size_t b = 0; b < 8U; b++) {
                    uint64_t m = -(uint64_t)((lf >> b) & 1U);
                    uint64_t *vp = V_planes[(size_t)j * 8U + b];
                    for (size_t w = 0; w < S_VEC_WORDS; w++) {
                        vp[w] ^= r_vecs[k][w] & m;
                    }
                }
            }
        }
        polaron_zeroize(r_vecs, sizeof(r_vecs));

        uint8_t tcom[32];
        sha3_256_final(tcom, &tctx);
        sha3_256_absorb(&h_com_ctx, tcom, 32);
    }

    uint8_t delta_0[S_N_BYTES];
    for (size_t w = 0; w < 4U; w++) {
        store64_le(delta_0 + w * 8U, load64_le(s_bytes + w * 8U) ^ u_trees[0][w]);
    }
    sha3_256_absorb(&h_com_ctx, delta_0, S_N_BYTES);

    uint8_t deltas_align[S_TAU - 1U][S_VEC_BYTES];
    for (size_t j = 1; j < S_TAU; j++) {
        uint64_t diff[S_VEC_WORDS];
        for (size_t w = 0; w < S_VEC_WORDS; w++) {
            diff[w] = u_trees[0][w] ^ u_trees[j][w];
        }
        pack_vec67(deltas_align[j - 1U], diff);
        sha3_256_absorb(&h_com_ctx, deltas_align[j - 1U], S_VEC_BYTES);
    }

    uint8_t h_com[32];
    sha3_256_final(h_com, &h_com_ctx);

    /* Pass 2: Challenge 1 */
    uint64_t H_prime[S_PAD_BITS][7];
    gf2_136 gamma_k[S_M_DIRS];
    derive_ch1_128s(H_prime, gamma_k, h_com, msg_hash, pk);

    /* Pass 3: Consistency check + GF(2^136) Pauli crystal proof */
    uint8_t u_tilde[S_PAD_BYTES];
    uint8_t V_tilde[S_EXT_BITS][S_PAD_BYTES];
    apply_h_chk_128s(u_tilde, H_prime, u_trees[0]);
    for (size_t t = 0; t < S_EXT_BITS; t++) {
        apply_h_chk_128s(V_tilde[t], H_prime, V_planes[t]);
    }

    /* Transpose witness bit-planes into V_s[256] in GF(2^136) */
    gf2_136 V_s[S_N_SITES];
    for (size_t i = 0; i < S_N_SITES; i++) {
        size_t w_idx = i >> 6;
        unsigned int b_pos = (unsigned int)(i & 63U);
        uint64_t lo = 0, mid = 0, hi = 0;
        for (size_t t = 0; t < 64U; t++) lo  |= ((V_planes[t][w_idx] >> b_pos) & 1ULL) << t;
        for (size_t t = 0; t < 64U; t++) mid |= ((V_planes[64U + t][w_idx] >> b_pos) & 1ULL) << t;
        for (size_t t = 0; t < 8U; t++)  hi  |= ((V_planes[128U + t][w_idx] >> b_pos) & 1ULL) << t;
        V_s[i].lo = lo; V_s[i].mid = mid; V_s[i].hi = hi;
    }

    uint8_t u0_bytes[S_VEC_BYTES];
    pack_vec67(u0_bytes, u_trees[0]);
    gf2_136 u_star = gf2_136_from_bytes(u0_bytes + S_N_BYTES);
    gf2_136 V_star = compute_star_from_planes(V_planes);

    /* Stream H & J with L2-resident 8-bit Four-Russians table to compute A1 and A0 */
    uint64_t t8[32][256][4];
    build_gamma_t8(t8, gamma_k);

    /* crystal_seed is public pk[0..31]; declassify before streaming public H/J into public t8. */
    POLARON_CT_DECLASSIFY(crystal_seed, 32);
    aes128_ctx aes_h, aes_j;
    expand_crystal_ciphers(&aes_h, &aes_j, crystal_seed);

    uint8_t row_buf[S_N_SITES * S_M_BYTES];
    uint8_t iv[16] = {0};
    gf2_136 acc_a1[S_N_SITES];
    aes128_ctr_prg(&aes_h, iv, row_buf, S_N_SITES * S_M_BYTES);
    combine_gamma_rows(acc_a1, row_buf, S_N_SITES, t8);

    gf2_136 jt_row[S_N_SITES];
    gf2_136 A0 = { 0, 0, 0 };
    uint32_t j_ctr = 0;
    for (size_t i = 0; i < S_N_SITES - 1U; i++) {
        size_t row_pairs = (S_N_SITES - 1U) - i;
        store32_le(iv, j_ctr);
        aes128_ctr_prg(&aes_j, iv, row_buf, row_pairs * S_M_BYTES);
        j_ctr += (uint32_t)(row_pairs * 2U);

        combine_gamma_rows(jt_row, row_buf, row_pairs, t8);

        uint64_t mi = get_bit_mask(s_bytes, i);
        for (size_t d = 0; d < row_pairs; d++) {
            size_t j = i + 1U + d;
            uint64_t mj = get_bit_mask(s_bytes, j);
            acc_a1[i].lo  ^= jt_row[d].lo  & mj;
            acc_a1[i].mid ^= jt_row[d].mid & mj;
            acc_a1[i].hi  ^= jt_row[d].hi  & mj;
            acc_a1[j].lo  ^= jt_row[d].lo  & mi;
            acc_a1[j].mid ^= jt_row[d].mid & mi;
            acc_a1[j].hi  ^= jt_row[d].hi  & mi;
        }

        gf2_136 row_a0 = gf2_136_inner_prod(jt_row, V_s + (i + 1U), row_pairs);
        A0 = gf2_136_add(A0, gf2_136_mul(V_s[i], row_a0));
    }

    gf2_136 A1 = gf2_136_inner_prod(V_s, acc_a1, S_N_SITES);
    uint8_t A1_tilde_bytes[S_EXT_BYTES], A0_tilde_bytes[S_EXT_BYTES];
    gf2_136_to_bytes(A1_tilde_bytes, gf2_136_add(A1, u_star));
    gf2_136_to_bytes(A0_tilde_bytes, gf2_136_add(A0, V_star));

    uint8_t h_eval[32];
    {
        keccak_ctx ectx;
        sha3_256_init(&ectx);
        sha3_256_absorb(&ectx, (const uint8_t *)"POLARON128S-V1-HEVAL", 20);
        sha3_256_absorb(&ectx, h_com, 32);
        sha3_256_absorb(&ectx, u_tilde, S_PAD_BYTES);
        for (size_t t = 0; t < S_EXT_BITS; t++) {
            sha3_256_absorb(&ectx, V_tilde[t], S_PAD_BYTES);
        }
        sha3_256_absorb(&ectx, A1_tilde_bytes, S_EXT_BYTES);
        sha3_256_absorb(&ectx, A0_tilde_bytes, S_EXT_BYTES);
        sha3_256_final(h_eval, &ectx);
    }

    /* Pass 4: Challenge 2 (136-bit public Delta derived from public h_eval, msg_hash, pk) */
    uint8_t delta_bytes[S_EXT_BYTES];
    derive_delta_128s(delta_bytes, h_eval, msg_hash, pk);
    POLARON_CT_DECLASSIFY(delta_bytes, sizeof(delta_bytes));

    /* Pass 5: Serialize fixed 3,955-byte signature */
    size_t off = 0;
    memcpy(sig + off, sig_salt, 32); off += 32;
    memcpy(sig + off, h_com, 32);    off += 32;
    memcpy(sig + off, h_eval, 32);   off += 32;
    memcpy(sig + off, delta_0, S_N_BYTES); off += S_N_BYTES;
    for (size_t j = 0; j < S_TAU - 1U; j++) {
        memcpy(sig + off, deltas_align[j], S_VEC_BYTES);
        off += S_VEC_BYTES;
    }
    memcpy(sig + off, u_tilde, S_PAD_BYTES);       off += S_PAD_BYTES;
    memcpy(sig + off, A1_tilde_bytes, S_EXT_BYTES); off += S_EXT_BYTES;

    for (size_t j = 0; j < S_TAU; j++) {
        uint16_t hidden = (uint16_t)delta_bytes[j];
        uint16_t cur = 256U + hidden;
        for (size_t lvl = 0; lvl < S_TREE_DEPTH; lvl++) {
            memcpy(sig + off, trees_nodes[j][cur ^ 1U], 16);
            off += 16;
            cur >>= 1;
        }
        memcpy(sig + off, trees_lc[j][hidden], 32);
        off += 32;
    }

    /* Scrub all sensitive stack buffers before returning */
    polaron_zeroize(sk_copy, sizeof(sk_copy));
    polaron_zeroize(rand_copy, sizeof(rand_copy));
    polaron_zeroize(s_bytes, sizeof(s_bytes));
    polaron_zeroize(ggm_key_full, sizeof(ggm_key_full));
    polaron_zeroize(&aes_ggm, sizeof(aes_ggm));
    polaron_zeroize(trees_nodes, sizeof(trees_nodes));
    polaron_zeroize(trees_lc, sizeof(trees_lc));
    polaron_zeroize(u_trees, sizeof(u_trees));
    polaron_zeroize(V_planes, sizeof(V_planes));
    polaron_zeroize(V_s, sizeof(V_s));
    polaron_zeroize(u0_bytes, sizeof(u0_bytes));
    polaron_zeroize(acc_a1, sizeof(acc_a1));
    polaron_zeroize(A0_tilde_bytes, sizeof(A0_tilde_bytes));

    return (off == POLARON128S_SIG_BYTES) ? 0 : -1;
}

int polaron128s_verify(
    const uint8_t sig[POLARON128S_SIG_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t pk[POLARON128S_PK_BYTES]
) {
    if (!sig || (!msg && msg_len > 0) || !pk) return -1;

    const uint8_t *crystal_seed = pk;
    const uint8_t *v_pub = pk + 32;

    size_t off = 0;
    const uint8_t *sig_salt = sig + off; off += 32;
    const uint8_t *h_com    = sig + off; off += 32;
    const uint8_t *h_eval   = sig + off; off += 32;
    const uint8_t *delta_0  = sig + off; off += S_N_BYTES;
    const uint8_t *deltas_align = sig + off; off += (S_TAU - 1U) * S_VEC_BYTES;
    const uint8_t *u_tilde  = sig + off; off += S_PAD_BYTES;
    const uint8_t *A1_tilde_bytes = sig + off; off += S_EXT_BYTES;

    uint8_t msg_hash[32], ggm_key_full[32];
    {
        keccak_ctx ctx;
        sha3_256_init(&ctx);
        sha3_256_absorb(&ctx, (const uint8_t *)"POLARON128S-V1-MSG", 18);
        if (msg_len) sha3_256_absorb(&ctx, msg, msg_len);
        sha3_256_final(msg_hash, &ctx);

        sha3_256_init(&ctx);
        sha3_256_absorb(&ctx, (const uint8_t *)"POLARON128S-V1-GGMK", 19);
        sha3_256_absorb(&ctx, sig_salt, 32);
        sha3_256_final(ggm_key_full, &ctx);
    }

    aes128_ctx aes_ggm;
    aes128_init(&aes_ggm, ggm_key_full);

    uint64_t H_prime[S_PAD_BITS][7];
    gf2_136 gamma_k[S_M_DIRS];
    derive_ch1_128s(H_prime, gamma_k, h_com, msg_hash, pk);

    uint8_t delta_bytes[S_EXT_BYTES];
    derive_delta_128s(delta_bytes, h_eval, msg_hash, pk);
    gf2_136 delta_gf = gf2_136_from_bytes(delta_bytes);

    keccak_ctx h_com_ctx;
    sha3_256_init(&h_com_ctx);
    sha3_256_absorb(&h_com_ctx, (const uint8_t *)"POLARON128S-V1-HCOM", 19);
    sha3_256_absorb(&h_com_ctx, sig_salt, 32);
    sha3_256_absorb(&h_com_ctx, pk, POLARON128S_PK_BYTES);
    sha3_256_absorb(&h_com_ctx, msg_hash, 32);

    uint64_t Q_aligned[S_EXT_BITS][S_VEC_WORDS];
    uint8_t V_tilde_rec[S_EXT_BITS][S_PAD_BYTES];

    static const uint8_t zero_seed[16] = {0};
    static const uint8_t dom0[4] = { 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t dom1[4] = { 0x01, 0x01, 0x01, 0x01 };

    uint8_t nodes4[4][512][16];
    uint8_t populated4[4][512];
    uint64_t r_vecs[4][S_VEC_WORDS];
    uint8_t child_buf[64];

    /* Trees 0..15 in 4 batches of 4 parallel trees */
    for (uint8_t base = 0; base < 16U; base += 4U) {
        uint8_t tids[4] = { base, (uint8_t)(base + 1U), (uint8_t)(base + 2U), (uint8_t)(base + 3U) };
        const uint8_t *hidden_lcs[4];
        uint8_t hiddens[4];

        memset(populated4, 0, sizeof(populated4));
        for (size_t k = 0; k < 4; k++) {
            const uint8_t *path = sig + off; off += S_TREE_DEPTH * 16;
            hidden_lcs[k] = sig + off; off += 32;
            hiddens[k] = delta_bytes[tids[k]];

            uint16_t cur = 256U + (uint16_t)hiddens[k];
            for (size_t lvl = 0; lvl < S_TREE_DEPTH; lvl++) {
                uint16_t sib = cur ^ 1U;
                memcpy(nodes4[k][sib], path + lvl * 16, 16);
                populated4[k][sib] = 1;
                cur >>= 1;
            }
        }

        /* Level-by-level GGM expansion: 4*(2^d - 1) nodes at depth d (100% 4-way full) */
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
                const uint8_t *parents[4];
                for (size_t m = 0; m < 4; m++) {
                    size_t ln = q_lane[q + m];
                    uint16_t idx = q_idx[q + m];
                    b_tids[m] = tids[ln];
                    b_idxs[m] = idx;
                    parents[m] = nodes4[ln][idx];
                    populated4[ln][2U * idx] = 1;
                    populated4[ln][2U * idx + 1U] = 1;
                }
                mmo_x4(&aes_ggm, child_buf, parents, dom0, b_tids, b_idxs);
                for (size_t m = 0; m < 4; m++) {
                    memcpy(nodes4[q_lane[q + m]][2U * q_idx[q + m]], child_buf + m * 16U, 16);
                }
                mmo_x4(&aes_ggm, child_buf, parents, dom1, b_tids, b_idxs);
                for (size_t m = 0; m < 4; m++) {
                    memcpy(nodes4[q_lane[q + m]][2U * q_idx[q + m] + 1U], child_buf + m * 16U, 16);
                }
            }
        }

        keccak_x4_ctx tctx4;
        sha3_256_x4_init(&tctx4);
        sha3_256_x4_absorb_same(&tctx4, (const uint8_t *)"POLARON128S-V1-TCOM", 19);
        sha3_256_x4_absorb(&tctx4, &tids[0], &tids[1], &tids[2], &tids[3], 1);

        uint64_t q_raw[4][8][S_VEC_WORDS];
        memset(q_raw, 0, sizeof(q_raw));
        uint8_t lc_buf[4][32];

        for (size_t leaf = 0; leaf < S_M_LEAVES; leaf++) {
            uint8_t lf = (uint8_t)leaf;
            uint8_t larr[4] = { lf, lf, lf, lf };
            const uint8_t *lseeds[4];
            uint8_t *lc_outs[4] = { lc_buf[0], lc_buf[1], lc_buf[2], lc_buf[3] };
            for (size_t k = 0; k < 4; k++) {
                lseeds[k] = (lf == hiddens[k]) ? zero_seed : nodes4[k][256U + leaf];
            }
            expand_leaves_x4(&aes_ggm, lc_outs, r_vecs, lseeds, tids, larr);
            for (size_t k = 0; k < 4; k++) {
                if (lf == hiddens[k]) {
                    memcpy(lc_buf[k], hidden_lcs[k], 32);
                }
            }
            sha3_256_x4_absorb(&tctx4, lc_buf[0], lc_buf[1], lc_buf[2], lc_buf[3], 32);

            for (size_t k = 0; k < 4; k++) {
                uint8_t diff = (uint8_t)(lf ^ hiddens[k]);
                if (diff == 0) continue;
                for (size_t b = 0; b < 8U; b++) {
                    if ((diff >> b) & 1U) {
                        for (size_t w = 0; w < S_VEC_WORDS; w++) {
                            q_raw[k][b][w] ^= r_vecs[k][w];
                        }
                    }
                }
            }
        }

        uint8_t tcoms[4][32];
        sha3_256_x4_final(tcoms[0], tcoms[1], tcoms[2], tcoms[3], &tctx4);

        for (size_t k = 0; k < 4; k++) {
            uint8_t j = tids[k];
            sha3_256_absorb(&h_com_ctx, tcoms[k], 32);

            uint64_t d_align[S_VEC_WORDS] = {0};
            if (j > 0) {
                unpack_vec67(d_align, deltas_align + (size_t)(j - 1U) * S_VEC_BYTES);
            }
            for (size_t b = 0; b < 8U; b++) {
                size_t plane_idx = (size_t)j * 8U + b;
                uint64_t dbit = (uint64_t)((hiddens[k] >> b) & 1U);
                uint64_t dm = -dbit;
                for (size_t w = 0; w < S_VEC_WORDS; w++) {
                    Q_aligned[plane_idx][w] = q_raw[k][b][w] ^ (d_align[w] & dm);
                }
                apply_h_chk_128s(V_tilde_rec[plane_idx], H_prime, Q_aligned[plane_idx]);
                if (dbit) {
                    for (size_t i = 0; i < S_PAD_BYTES; i++) {
                        V_tilde_rec[plane_idx][i] ^= u_tilde[i];
                    }
                }
            }
        }
    }

    /* Tree 16 */
    {
        const uint8_t j = 16U;
        const uint8_t tids_16[4] = { j, j, j, j };
        const uint8_t *path = sig + off; off += S_TREE_DEPTH * 16;
        const uint8_t *hidden_lc = sig + off; off += 32;
        uint8_t hidden = delta_bytes[j];

        memset(populated4[0], 0, 512);
        uint16_t cur = 256U + (uint16_t)hidden;
        for (size_t lvl = 0; lvl < S_TREE_DEPTH; lvl++) {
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
                if (populated4[0][idx]) q_idx[q_len++] = idx;
            }
            size_t q = 0;
            for (; q + 4U <= q_len; q += 4U) {
                uint16_t idxs[4] = { q_idx[q], q_idx[q + 1], q_idx[q + 2], q_idx[q + 3] };
                const uint8_t *parents[4] = {
                    nodes4[0][idxs[0]], nodes4[0][idxs[1]],
                    nodes4[0][idxs[2]], nodes4[0][idxs[3]]
                };
                mmo_x4(&aes_ggm, child_buf, parents, dom0, tids_16, idxs);
                for (size_t m = 0; m < 4; m++) {
                    memcpy(nodes4[0][2U * idxs[m]], child_buf + m * 16U, 16);
                    populated4[0][2U * idxs[m]] = 1;
                }
                mmo_x4(&aes_ggm, child_buf, parents, dom1, tids_16, idxs);
                for (size_t m = 0; m < 4; m++) {
                    memcpy(nodes4[0][2U * idxs[m] + 1U], child_buf + m * 16U, 16);
                    populated4[0][2U * idxs[m] + 1U] = 1;
                }
            }
            for (; q < q_len; q++) {
                uint16_t idx = q_idx[q];
                mmo_1(&aes_ggm, nodes4[0][2U * idx], nodes4[0][idx], 0x00, j, idx);
                mmo_1(&aes_ggm, nodes4[0][2U * idx + 1U], nodes4[0][idx], 0x01, j, idx);
                populated4[0][2U * idx] = 1;
                populated4[0][2U * idx + 1U] = 1;
            }
        }

        keccak_ctx tctx;
        sha3_256_init(&tctx);
        sha3_256_absorb(&tctx, (const uint8_t *)"POLARON128S-V1-TCOM", 19);
        sha3_256_absorb(&tctx, &j, 1);

        uint64_t q_raw[8][S_VEC_WORDS];
        memset(q_raw, 0, sizeof(q_raw));
        uint8_t lc_buf[4][32];

        for (size_t leaf = 0; leaf < S_M_LEAVES; leaf += 4U) {
            uint8_t larr[4] = {
                (uint8_t)leaf, (uint8_t)(leaf + 1U), (uint8_t)(leaf + 2U), (uint8_t)(leaf + 3U)
            };
            const uint8_t *lseeds[4];
            uint8_t *lc_outs[4] = { lc_buf[0], lc_buf[1], lc_buf[2], lc_buf[3] };
            for (size_t k = 0; k < 4; k++) {
                lseeds[k] = (larr[k] == hidden) ? zero_seed : nodes4[0][256U + larr[k]];
            }
            expand_leaves_x4(&aes_ggm, lc_outs, r_vecs, lseeds, tids_16, larr);
            for (size_t k = 0; k < 4; k++) {
                if (larr[k] == hidden) memcpy(lc_buf[k], hidden_lc, 32);
                sha3_256_absorb(&tctx, lc_buf[k], 32);

                uint8_t diff = (uint8_t)(larr[k] ^ hidden);
                if (diff == 0) continue;
                for (size_t b = 0; b < 8U; b++) {
                    if ((diff >> b) & 1U) {
                        for (size_t w = 0; w < S_VEC_WORDS; w++) {
                            q_raw[b][w] ^= r_vecs[k][w];
                        }
                    }
                }
            }
        }

        uint8_t tcom[32];
        sha3_256_final(tcom, &tctx);
        sha3_256_absorb(&h_com_ctx, tcom, 32);

        uint64_t d_align[S_VEC_WORDS];
        unpack_vec67(d_align, deltas_align + (size_t)(j - 1U) * S_VEC_BYTES);
        for (size_t b = 0; b < 8U; b++) {
            size_t plane_idx = (size_t)j * 8U + b;
            uint64_t dbit = (uint64_t)((hidden >> b) & 1U);
            uint64_t dm = -dbit;
            for (size_t w = 0; w < S_VEC_WORDS; w++) {
                Q_aligned[plane_idx][w] = q_raw[b][w] ^ (d_align[w] & dm);
            }
            apply_h_chk_128s(V_tilde_rec[plane_idx], H_prime, Q_aligned[plane_idx]);
            if (dbit) {
                for (size_t i = 0; i < S_PAD_BYTES; i++) {
                    V_tilde_rec[plane_idx][i] ^= u_tilde[i];
                }
            }
        }
    }

    sha3_256_absorb(&h_com_ctx, delta_0, S_N_BYTES);
    sha3_256_absorb(&h_com_ctx, deltas_align, (S_TAU - 1U) * S_VEC_BYTES);
    uint8_t h_com_prime[32];
    sha3_256_final(h_com_prime, &h_com_ctx);
    if (ct_memcmp(h_com_prime, h_com, 32) != 0) return -1;

    /* Assemble Q_s[256] and Q_star in GF(2^136) */
    uint64_t d0_words[4];
    for (size_t w = 0; w < 4U; w++) d0_words[w] = load64_le(delta_0 + w * 8U);

    uint64_t Q_s_planes[S_EXT_BITS][4];
    for (size_t t = 0; t < S_EXT_BITS; t++) {
        uint64_t dm = -((uint64_t)((delta_bytes[t >> 3] >> (t & 7U)) & 1U));
        for (size_t w = 0; w < 4U; w++) {
            Q_s_planes[t][w] = Q_aligned[t][w] ^ (d0_words[w] & dm);
        }
    }

    gf2_136 Q_s[S_N_SITES];
    for (size_t i = 0; i < S_N_SITES; i++) {
        size_t w_idx = i >> 6;
        unsigned int b_pos = (unsigned int)(i & 63U);
        uint64_t lo = 0, mid = 0, hi = 0;
        for (size_t t = 0; t < 64U; t++) lo  |= ((Q_s_planes[t][w_idx] >> b_pos) & 1ULL) << t;
        for (size_t t = 0; t < 64U; t++) mid |= ((Q_s_planes[64U + t][w_idx] >> b_pos) & 1ULL) << t;
        for (size_t t = 0; t < 8U; t++)  hi  |= ((Q_s_planes[128U + t][w_idx] >> b_pos) & 1ULL) << t;
        Q_s[i].lo = lo; Q_s[i].mid = mid; Q_s[i].hi = hi;
    }

    gf2_136 Q_star = compute_star_from_planes(Q_aligned);

    /* Stream H & J with 8-bit Four-Russians table and evaluate verification equation */
    uint64_t t8[32][256][4];
    build_gamma_t8(t8, gamma_k);

    aes128_ctx aes_h, aes_j;
    expand_crystal_ciphers(&aes_h, &aes_j, crystal_seed);

    uint8_t row_buf[S_N_SITES * S_M_BYTES];
    uint8_t iv[16] = {0};
    gf2_136 ht_rows[S_N_SITES];
    aes128_ctr_prg(&aes_h, iv, row_buf, S_N_SITES * S_M_BYTES);
    combine_gamma_rows(ht_rows, row_buf, S_N_SITES, t8);
    gf2_136 lin_raw = gf2_136_inner_prod(ht_rows, Q_s, S_N_SITES);

    gf2_136 jt_row[S_N_SITES];
    gf2_136 quad_term = { 0, 0, 0 };
    uint32_t j_ctr = 0;
    for (size_t i = 0; i < S_N_SITES - 1U; i++) {
        size_t row_pairs = (S_N_SITES - 1U) - i;
        store32_le(iv, j_ctr);
        aes128_ctr_prg(&aes_j, iv, row_buf, row_pairs * S_M_BYTES);
        j_ctr += (uint32_t)(row_pairs * 2U);

        combine_gamma_rows(jt_row, row_buf, row_pairs, t8);
        gf2_136 row_q = gf2_136_inner_prod(jt_row, Q_s + (i + 1U), row_pairs);
        quad_term = gf2_136_add(quad_term, gf2_136_mul(Q_s[i], row_q));
    }

    gf2_136 gamma_v;
    combine_gamma_rows(&gamma_v, v_pub, 1, t8);

    gf2_136 delta_sq = gf2_136_sq(delta_gf);
    gf2_136 A1_tilde = gf2_136_from_bytes(A1_tilde_bytes);

    gf2_136 A0_prime = quad_term;
    A0_prime = gf2_136_add(A0_prime, gf2_136_mul(delta_gf, lin_raw));
    A0_prime = gf2_136_add(A0_prime, gf2_136_mul(delta_sq, gamma_v));
    A0_prime = gf2_136_add(A0_prime, Q_star);
    A0_prime = gf2_136_add(A0_prime, gf2_136_mul(delta_gf, A1_tilde));

    uint8_t A0_prime_bytes[S_EXT_BYTES];
    gf2_136_to_bytes(A0_prime_bytes, A0_prime);

    uint8_t h_eval_prime[32];
    {
        keccak_ctx ectx;
        sha3_256_init(&ectx);
        sha3_256_absorb(&ectx, (const uint8_t *)"POLARON128S-V1-HEVAL", 20);
        sha3_256_absorb(&ectx, h_com, 32);
        sha3_256_absorb(&ectx, u_tilde, S_PAD_BYTES);
        for (size_t t = 0; t < S_EXT_BITS; t++) {
            sha3_256_absorb(&ectx, V_tilde_rec[t], S_PAD_BYTES);
        }
        sha3_256_absorb(&ectx, A1_tilde_bytes, S_EXT_BYTES);
        sha3_256_absorb(&ectx, A0_prime_bytes, S_EXT_BYTES);
        sha3_256_final(h_eval_prime, &ectx);
    }

    return (ct_memcmp(h_eval_prime, h_eval, 32) == 0) ? 0 : -1;
}
