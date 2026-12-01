/*
 * Constant-Time Full-Bitsliced Portable C99 AES-128 + Runtime AES-NI Dispatch.
 *
 * Security hygiene:
 *   - ZERO S-box lookup tables (immune to cache-timing attacks).
 *   - All 10 AES rounds (SubBytes, ShiftRows, MixColumns, AddRoundKey) execute
 *     entirely in 64-bit bitsliced representation (4 AES blocks in parallel,
 *     bit layout pos = 16*row + 4*col + blk).
 */

#include "aes128.h"
#include "cpu_features.h"
#include <string.h>

static inline uint64_t rotr64(uint64_t x, unsigned int s) {
    return (x >> s) | (x << (64U - s));
}

/* =========================================================================
 * Bitsliced GF(2^8) = F_2[x] / (x^8 + x^4 + x^3 + x + 1) on 64-byte batches
 * ========================================================================= */

static inline void bs_gf256_sq(uint64_t out[8], const uint64_t a[8]) {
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

static inline void bs_gf256_mul(uint64_t out[8], const uint64_t a[8], const uint64_t b[8]) {
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
    uint64_t a4 = a[4], a5 = a[5], a6 = a[6], a7 = a[7];
    uint64_t b0 = b[0], b1 = b[1], b2 = b[2], b3 = b[3];
    uint64_t b4 = b[4], b5 = b[5], b6 = b[6], b7 = b[7];

    uint64_t p0  = (a0 & b0);
    uint64_t p1  = (a0 & b1) ^ (a1 & b0);
    uint64_t p2  = (a0 & b2) ^ (a1 & b1) ^ (a2 & b0);
    uint64_t p3  = (a0 & b3) ^ (a1 & b2) ^ (a2 & b1) ^ (a3 & b0);
    uint64_t p4  = (a0 & b4) ^ (a1 & b3) ^ (a2 & b2) ^ (a3 & b1) ^ (a4 & b0);
    uint64_t p5  = (a0 & b5) ^ (a1 & b4) ^ (a2 & b3) ^ (a3 & b2) ^ (a4 & b1) ^ (a5 & b0);
    uint64_t p6  = (a0 & b6) ^ (a1 & b5) ^ (a2 & b4) ^ (a3 & b3) ^ (a4 & b2) ^ (a5 & b1) ^ (a6 & b0);
    uint64_t p7  = (a0 & b7) ^ (a1 & b6) ^ (a2 & b5) ^ (a3 & b4) ^ (a4 & b3) ^ (a5 & b2) ^ (a6 & b1) ^ (a7 & b0);
    uint64_t p8  = (a1 & b7) ^ (a2 & b6) ^ (a3 & b5) ^ (a4 & b4) ^ (a5 & b3) ^ (a6 & b2) ^ (a7 & b1);
    uint64_t p9  = (a2 & b7) ^ (a3 & b6) ^ (a4 & b5) ^ (a5 & b4) ^ (a6 & b3) ^ (a7 & b2);
    uint64_t p10 = (a3 & b7) ^ (a4 & b6) ^ (a5 & b5) ^ (a6 & b4) ^ (a7 & b3);
    uint64_t p11 = (a4 & b7) ^ (a5 & b6) ^ (a6 & b5) ^ (a7 & b4);
    uint64_t p12 = (a5 & b7) ^ (a6 & b6) ^ (a7 & b5);
    uint64_t p13 = (a6 & b7) ^ (a7 & b6);
    uint64_t p14 = (a7 & b7);

    /* Reduce p14..p8 mod x^8 + x^4 + x^3 + x + 1 */
    p10 ^= p14; p9  ^= p14; p7 ^= p14; p6 ^= p14;
    p9  ^= p13; p8  ^= p13; p6 ^= p13; p5 ^= p13;
    p8  ^= p12; p7  ^= p12; p5 ^= p12; p4 ^= p12;
    p7  ^= p11; p6  ^= p11; p4 ^= p11; p3 ^= p11;
    p6  ^= p10; p5  ^= p10; p3 ^= p10; p2 ^= p10;
    p5  ^= p9;  p4  ^= p9;  p2 ^= p9;  p1 ^= p9;
    p4  ^= p8;  p3  ^= p8;  p1 ^= p8;  p0 ^= p8;

    out[0] = p0; out[1] = p1; out[2] = p2; out[3] = p3;
    out[4] = p4; out[5] = p5; out[6] = p6; out[7] = p7;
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

    q[0] = ~(inv[0] ^ inv[4] ^ inv[5] ^ inv[6] ^ inv[7]);
    q[1] = ~(inv[1] ^ inv[5] ^ inv[6] ^ inv[7] ^ inv[0]);
    q[2] =   inv[2] ^ inv[6] ^ inv[7] ^ inv[0] ^ inv[1];
    q[3] =   inv[3] ^ inv[7] ^ inv[0] ^ inv[1] ^ inv[2];
    q[4] =   inv[4] ^ inv[0] ^ inv[1] ^ inv[2] ^ inv[3];
    q[5] = ~(inv[5] ^ inv[1] ^ inv[2] ^ inv[3] ^ inv[4]);
    q[6] = ~(inv[6] ^ inv[2] ^ inv[3] ^ inv[4] ^ inv[5]);
    q[7] =   inv[7] ^ inv[3] ^ inv[4] ^ inv[5] ^ inv[6];
}

/* Bitsliced ShiftRows for 4 blocks in pos = 16*r + 4*c + b layout */
static inline void bs_shift_rows_4(uint64_t q[8]) {
    for (int k = 0; k < 8; k++) {
        uint64_t x = q[k];
        uint64_t r0 = x & 0x000000000000FFFFULL;
        uint64_t r1 = (x >> 16) & 0xFFFFULL;
        uint64_t r2 = (x >> 32) & 0xFFFFULL;
        uint64_t r3 = (x >> 48) & 0xFFFFULL;
        r1 = ((r1 >> 4)  | (r1 << 12)) & 0xFFFFULL;
        r2 = ((r2 >> 8)  | (r2 << 8))  & 0xFFFFULL;
        r3 = ((r3 >> 12) | (r3 << 4))  & 0xFFFFULL;
        q[k] = r0 | (r1 << 16) | (r2 << 32) | (r3 << 48);
    }
}

/* Bitsliced MixColumns for 4 blocks in pos = 16*r + 4*c + b layout */
static inline void bs_mix_columns_4(uint64_t q[8]) {
    uint64_t t[8], r1[8];
    for (int k = 0; k < 8; k++) {
        r1[k] = rotr64(q[k], 16);
        t[k] = q[k] ^ r1[k];
    }
    uint64_t xt0 = t[7];
    uint64_t xt1 = t[0] ^ t[7];
    uint64_t xt2 = t[1];
    uint64_t xt3 = t[2] ^ t[7];
    uint64_t xt4 = t[3] ^ t[7];
    uint64_t xt5 = t[4];
    uint64_t xt6 = t[5];
    uint64_t xt7 = t[6];

    q[0] = r1[0] ^ rotr64(t[0], 32) ^ xt0;
    q[1] = r1[1] ^ rotr64(t[1], 32) ^ xt1;
    q[2] = r1[2] ^ rotr64(t[2], 32) ^ xt2;
    q[3] = r1[3] ^ rotr64(t[3], 32) ^ xt3;
    q[4] = r1[4] ^ rotr64(t[4], 32) ^ xt4;
    q[5] = r1[5] ^ rotr64(t[5], 32) ^ xt5;
    q[6] = r1[6] ^ rotr64(t[6], 32) ^ xt6;
    q[7] = r1[7] ^ rotr64(t[7], 32) ^ xt7;
}

/* Pack 1..4 blocks into pos = 16*r + 4*c + b bitsliced representation */
static void pack_blocks_4(uint64_t q[8], const uint8_t *in, size_t nblocks) {
    memset(q, 0, sizeof(uint64_t) * 8U);
    for (size_t b = 0; b < nblocks; b++) {
        const uint8_t *blk = in + b * 16U;
        for (size_t c = 0; c < 4; c++) {
            for (size_t r = 0; r < 4; r++) {
                uint64_t v = blk[c * 4U + r];
                unsigned int pos = (unsigned int)(16U * r + 4U * c + b);
                q[0] |= ((v >> 0) & 1ULL) << pos;
                q[1] |= ((v >> 1) & 1ULL) << pos;
                q[2] |= ((v >> 2) & 1ULL) << pos;
                q[3] |= ((v >> 3) & 1ULL) << pos;
                q[4] |= ((v >> 4) & 1ULL) << pos;
                q[5] |= ((v >> 5) & 1ULL) << pos;
                q[6] |= ((v >> 6) & 1ULL) << pos;
                q[7] |= ((v >> 7) & 1ULL) << pos;
            }
        }
    }
}

static void unpack_blocks_4(uint8_t *out, const uint64_t q[8], size_t nblocks) {
    for (size_t b = 0; b < nblocks; b++) {
        uint8_t *blk = out + b * 16U;
        for (size_t c = 0; c < 4; c++) {
            for (size_t r = 0; r < 4; r++) {
                unsigned int pos = (unsigned int)(16U * r + 4U * c + b);
                blk[c * 4U + r] = (uint8_t)(
                    (((q[0] >> pos) & 1ULL) << 0) |
                    (((q[1] >> pos) & 1ULL) << 1) |
                    (((q[2] >> pos) & 1ULL) << 2) |
                    (((q[3] >> pos) & 1ULL) << 3) |
                    (((q[4] >> pos) & 1ULL) << 4) |
                    (((q[5] >> pos) & 1ULL) << 5) |
                    (((q[6] >> pos) & 1ULL) << 6) |
                    (((q[7] >> pos) & 1ULL) << 7)
                );
            }
        }
    }
}

/* Broadcast a single 16-byte round key across all 4 block lanes and XOR into q[8] */
static void bs_add_rk_4(uint64_t q[8], const uint8_t rk[16]) {
    uint64_t k0 = 0, k1 = 0, k2 = 0, k3 = 0, k4 = 0, k5 = 0, k6 = 0, k7 = 0;
    for (size_t c = 0; c < 4; c++) {
        for (size_t r = 0; r < 4; r++) {
            uint64_t v = rk[c * 4U + r];
            unsigned int sh = (unsigned int)(16U * r + 4U * c);
            k0 |= (-(uint64_t)((v >> 0) & 1ULL) & 0xFULL) << sh;
            k1 |= (-(uint64_t)((v >> 1) & 1ULL) & 0xFULL) << sh;
            k2 |= (-(uint64_t)((v >> 2) & 1ULL) & 0xFULL) << sh;
            k3 |= (-(uint64_t)((v >> 3) & 1ULL) & 0xFULL) << sh;
            k4 |= (-(uint64_t)((v >> 4) & 1ULL) & 0xFULL) << sh;
            k5 |= (-(uint64_t)((v >> 5) & 1ULL) & 0xFULL) << sh;
            k6 |= (-(uint64_t)((v >> 6) & 1ULL) & 0xFULL) << sh;
            k7 |= (-(uint64_t)((v >> 7) & 1ULL) & 0xFULL) << sh;
        }
    }
    q[0] ^= k0; q[1] ^= k1; q[2] ^= k2; q[3] ^= k3;
    q[4] ^= k4; q[5] ^= k5; q[6] ^= k6; q[7] ^= k7;
}

static void aes128_init_portable(aes128_ctx *ctx, const uint8_t key[16]) {
    static const uint8_t RCON[10] = {
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
    };
    memcpy(ctx->rk[0], key, 16);
    for (int r = 1; r <= 10; r++) {
        const uint8_t *prev = ctx->rk[r - 1];
        uint8_t *cur = ctx->rk[r];
        uint8_t temp[4] = { prev[13], prev[14], prev[15], prev[12] };
        uint64_t q[8] = {0};
        for (size_t i = 0; i < 4; i++) {
            uint64_t b = temp[i];
            for (size_t k = 0; k < 8; k++) q[k] |= ((b >> k) & 1ULL) << i;
        }
        bs_aes_sbox_64(q);
        for (size_t i = 0; i < 4; i++) {
            uint8_t v = 0;
            for (size_t k = 0; k < 8; k++) v |= (uint8_t)(((q[k] >> i) & 1ULL) << k);
            temp[i] = v;
        }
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
    uint64_t q[8];
    pack_blocks_4(q, in, nblocks);
    bs_add_rk_4(q, ctx->rk[0]);

    for (int r = 1; r < 10; r++) {
        bs_aes_sbox_64(q);
        bs_shift_rows_4(q);
        bs_mix_columns_4(q);
        bs_add_rk_4(q, ctx->rk[r]);
    }
    bs_aes_sbox_64(q);
    bs_shift_rows_4(q);
    bs_add_rk_4(q, ctx->rk[10]);

    unpack_blocks_4(out, q, nblocks);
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
