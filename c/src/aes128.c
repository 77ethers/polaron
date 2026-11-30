/*
 * Constant-Time Bitsliced Portable C99 AES-128 + Runtime AES-NI Dispatch.
 *
 * Security hygiene:
 *   - ZERO S-box lookup tables (immune to cache-timing attacks).
 *   - SubBytes evaluates up to 64 S-boxes (4 full AES blocks) simultaneously
 *     via bitsliced GF(2^8) Fermat inversion (x^254) + affine transform.
 *   - MixColumns uses branchless constant-time xtime.
 */

#include "aes128.h"
#include "cpu_features.h"
#include <string.h>

/* =========================================================================
 * Bitsliced GF(2^8) = F_2[x] / (x^8 + x^4 + x^3 + x + 1) on 64-byte batches
 * ========================================================================= */

static void bs_gf256_sq(uint64_t out[8], const uint64_t a[8]) {
    uint64_t t0 = a[0] ^ a[4] ^ a[6];
    uint64_t t1 = a[4] ^ a[6] ^ a[7];
    uint64_t t2 = a[1] ^ a[5];
    uint64_t t3 = a[4] ^ a[5] ^ a[6] ^ a[7];
    uint64_t t4 = a[2] ^ a[4] ^ a[7];
    uint64_t t5 = a[5] ^ a[6];
    uint64_t t6 = a[3] ^ a[5];
    uint64_t t7 = a[6] ^ a[7];
    out[0] = t0; out[1] = t1; out[2] = t2; out[3] = t3;
    out[4] = t4; out[5] = t5; out[6] = t6; out[7] = t7;
}

static void bs_gf256_mul(uint64_t out[8], const uint64_t a[8], const uint64_t b[8]) {
    uint64_t p[15] = {0};
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 8; j++) {
            p[i + j] ^= a[i] & b[j];
        }
    }
    for (int k = 6; k >= 0; k--) {
        uint64_t hi = p[8 + k];
        p[4 + k] ^= hi;
        p[3 + k] ^= hi;
        p[1 + k] ^= hi;
        p[0 + k] ^= hi;
    }
    for (int i = 0; i < 8; i++) {
        out[i] = p[i];
    }
}

static void bs_aes_sbox_64(uint64_t q[8]) {
    uint64_t x2[8], x3[8], x6[8], x12[8], x15[8], t[8], x240[8], x252[8], inv[8];

    bs_gf256_sq(x2, q);
    bs_gf256_mul(x3, q, x2);
    bs_gf256_sq(x6, x3);
    bs_gf256_sq(x12, x6);
    bs_gf256_mul(x15, x12, x3);
    bs_gf256_sq(t, x15);
    bs_gf256_sq(x240, t);
    bs_gf256_sq(t, x240);
    bs_gf256_sq(x240, t);
    bs_gf256_mul(x252, x240, x12);
    bs_gf256_mul(inv, x252, x2);

    /* AES affine transform: s_i = inv_i ^ inv_{i+4} ^ inv_{i+5} ^ inv_{i+6} ^ inv_{i+7} ^ c_i (c = 0x63) */
    q[0] = ~(inv[0] ^ inv[4] ^ inv[5] ^ inv[6] ^ inv[7]); /* c_0 = 1 */
    q[1] = ~(inv[1] ^ inv[5] ^ inv[6] ^ inv[7] ^ inv[0]); /* c_1 = 1 */
    q[2] =   inv[2] ^ inv[6] ^ inv[7] ^ inv[0] ^ inv[1];  /* c_2 = 0 */
    q[3] =   inv[3] ^ inv[7] ^ inv[0] ^ inv[1] ^ inv[2];  /* c_3 = 0 */
    q[4] =   inv[4] ^ inv[0] ^ inv[1] ^ inv[2] ^ inv[3];  /* c_4 = 0 */
    q[5] = ~(inv[5] ^ inv[1] ^ inv[2] ^ inv[3] ^ inv[4]); /* c_5 = 1 */
    q[6] = ~(inv[6] ^ inv[2] ^ inv[3] ^ inv[4] ^ inv[5]); /* c_6 = 1 */
    q[7] =   inv[7] ^ inv[3] ^ inv[4] ^ inv[5] ^ inv[6];  /* c_7 = 0 */
}

/* Pack up to 64 bytes into 8 bit-planes q[0..7] (constant-time). */
static void pack_bytes_to_bs(uint64_t q[8], const uint8_t *in, size_t nbytes) {
    memset(q, 0, sizeof(uint64_t) * 8U);
    for (size_t i = 0; i < nbytes; i++) {
        uint64_t b = in[i];
        q[0] |= ((b >> 0) & 1ULL) << i;
        q[1] |= ((b >> 1) & 1ULL) << i;
        q[2] |= ((b >> 2) & 1ULL) << i;
        q[3] |= ((b >> 3) & 1ULL) << i;
        q[4] |= ((b >> 4) & 1ULL) << i;
        q[5] |= ((b >> 5) & 1ULL) << i;
        q[6] |= ((b >> 6) & 1ULL) << i;
        q[7] |= ((b >> 7) & 1ULL) << i;
    }
}

static void unpack_bs_to_bytes(uint8_t *out, const uint64_t q[8], size_t nbytes) {
    for (size_t i = 0; i < nbytes; i++) {
        uint8_t v = (uint8_t)(
            (((q[0] >> i) & 1ULL) << 0) |
            (((q[1] >> i) & 1ULL) << 1) |
            (((q[2] >> i) & 1ULL) << 2) |
            (((q[3] >> i) & 1ULL) << 3) |
            (((q[4] >> i) & 1ULL) << 4) |
            (((q[5] >> i) & 1ULL) << 5) |
            (((q[6] >> i) & 1ULL) << 6) |
            (((q[7] >> i) & 1ULL) << 7)
        );
        out[i] = v;
    }
}

static inline uint8_t ct_xtime(uint8_t x) {
    uint8_t mask = (uint8_t)(-((uint8_t)(x >> 7)));
    return (uint8_t)((x << 1) ^ (0x1BU & mask));
}

static void shift_rows_1block(uint8_t s[16]) {
    uint8_t t;
    /* Row 1: shift left by 1 (indices 1, 5, 9, 13) */
    t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
    /* Row 2: shift left by 2 (indices 2, 6, 10, 14) */
    t = s[2]; s[2] = s[10]; s[10] = t;
    t = s[6]; s[6] = s[14]; s[14] = t;
    /* Row 3: shift left by 3 == right by 1 (indices 3, 7, 11, 15) */
    t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
}

static void mix_columns_1block(uint8_t s[16]) {
    for (int col = 0; col < 4; col++) {
        uint8_t *c = s + col * 4;
        uint8_t a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
        uint8_t t = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
        c[0] ^= (uint8_t)(t ^ ct_xtime((uint8_t)(a0 ^ a1)));
        c[1] ^= (uint8_t)(t ^ ct_xtime((uint8_t)(a1 ^ a2)));
        c[2] ^= (uint8_t)(t ^ ct_xtime((uint8_t)(a2 ^ a3)));
        c[3] ^= (uint8_t)(t ^ ct_xtime((uint8_t)(a3 ^ a0)));
    }
}

static void aes128_init_portable(aes128_ctx *ctx, const uint8_t key[16]) {
    static const uint8_t RCON[10] = {
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
    };
    memcpy(ctx->rk[0], key, 16);
    for (int r = 1; r <= 10; r++) {
        const uint8_t *prev = ctx->rk[r - 1];
        uint8_t *cur = ctx->rk[r];
        uint8_t temp[4] = { prev[13], prev[14], prev[15], prev[12] }; /* RotWord */
        uint64_t q[8];
        pack_bytes_to_bs(q, temp, 4);
        bs_aes_sbox_64(q);
        unpack_bs_to_bytes(temp, q, 4);
        temp[0] ^= RCON[r - 1];

        for (int i = 0; i < 4; i++)  cur[i] = (uint8_t)(prev[i] ^ temp[i]);
        for (int i = 4; i < 16; i++) cur[i] = (uint8_t)(prev[i] ^ cur[i - 4]);
    }
}

static void aes128_ecb_encrypt_n_portable(
    const aes128_ctx *ctx,
    uint8_t *out,
    const uint8_t *in,
    size_t nblocks /* 1..4 */
) {
    uint8_t st[64];
    size_t nbytes = nblocks * 16U;
    memcpy(st, in, nbytes);

    for (size_t b = 0; b < nblocks; b++) {
        for (size_t i = 0; i < 16; i++) {
            st[b * 16U + i] ^= ctx->rk[0][i];
        }
    }

    uint64_t q[8];
    for (int r = 1; r <= 10; r++) {
        pack_bytes_to_bs(q, st, nbytes);
        bs_aes_sbox_64(q);
        unpack_bs_to_bytes(st, q, nbytes);

        for (size_t b = 0; b < nblocks; b++) {
            uint8_t *blk = st + b * 16U;
            shift_rows_1block(blk);
            if (r < 10) {
                mix_columns_1block(blk);
            }
            for (size_t i = 0; i < 16; i++) {
                blk[i] ^= ctx->rk[r][i];
            }
        }
    }
    memcpy(out, st, nbytes);
}

/* =========================================================================
 * Runtime-Dispatched Public Functions
 * ========================================================================= */

void aes128_init(aes128_ctx *ctx, const uint8_t key[16]) {
#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (polaron_cpu_features() & POLARON_CPU_AES) {
        aes128_init_aesni(ctx, key);
        return;
    }
#endif
    aes128_init_portable(ctx, key);
}

void aes128_ecb_encrypt(const aes128_ctx *ctx, uint8_t out[16], const uint8_t in[16]) {
#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (polaron_cpu_features() & POLARON_CPU_AES) {
        aes128_ecb_encrypt_aesni(ctx, out, in);
        return;
    }
#endif
    aes128_ecb_encrypt_n_portable(ctx, out, in, 1);
}

void aes128_ecb_encrypt_x4(const aes128_ctx *ctx, uint8_t out[64], const uint8_t in[64]) {
#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (polaron_cpu_features() & POLARON_CPU_AES) {
        aes128_ecb_encrypt_x4_aesni(ctx, out, in);
        return;
    }
#endif
    aes128_ecb_encrypt_n_portable(ctx, out, in, 4);
}

static inline uint32_t load32_le(const uint8_t *p) {
    return ((uint32_t)p[0])       | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

void aes128_ctr_prg(const aes128_ctx *ctx, const uint8_t iv[16], uint8_t *out, size_t out_len) {
    uint8_t ctrs[64];
    uint8_t ks[64];
    uint32_t ctr = load32_le(iv);

    for (int k = 0; k < 4; k++) {
        memcpy(ctrs + k * 16, iv, 16);
    }

    while (out_len >= 64U) {
        store32_le(ctrs + 0,  ctr + 0U);
        store32_le(ctrs + 16, ctr + 1U);
        store32_le(ctrs + 32, ctr + 2U);
        store32_le(ctrs + 48, ctr + 3U);
        aes128_ecb_encrypt_x4(ctx, out, ctrs);
        ctr += 4U;
        out += 64U;
        out_len -= 64U;
    }

    if (out_len > 0) {
        size_t full_blks = (out_len + 15U) / 16U;
        if (full_blks > 1U) {
            for (size_t k = 0; k < 4; k++) {
                store32_le(ctrs + k * 16U, ctr + (uint32_t)k);
            }
            aes128_ecb_encrypt_x4(ctx, ks, ctrs);
        } else {
            store32_le(ctrs, ctr);
            aes128_ecb_encrypt(ctx, ks, ctrs);
        }
        memcpy(out, ks, out_len);
    }
}
