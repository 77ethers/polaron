/*
 * Standalone FIPS-202 Keccak-f[1600] (SHA3-256 and SHAKE256) in portable C99.
 * Constant-time permutation with zero secret-dependent branches or lookups.
 */

#include "keccak.h"
#include <string.h>

static inline uint64_t rotl64(uint64_t x, unsigned int s) {
    return (x << s) | (x >> (64U - s));
}

static const uint64_t KECCAKF_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static const unsigned int KECCAKF_ROTC[24] = {
    1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
    27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44
};

static const unsigned int KECCAKF_PILN[24] = {
    10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1
};

static void keccak_f1600(uint64_t st[25]) {
    uint64_t bc[5];
    for (int round = 0; round < 24; round++) {
        /* Theta */
        for (int i = 0; i < 5; i++) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (int i = 0; i < 5; i++) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) {
                st[j + i] ^= t;
            }
        }
        /* Rho & Pi */
        uint64_t t = st[1];
        for (int i = 0; i < 24; i++) {
            unsigned int j = KECCAKF_PILN[i];
            bc[0] = st[j];
            st[j] = rotl64(t, KECCAKF_ROTC[i]);
            t = bc[0];
        }
        /* Chi */
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) {
                bc[i] = st[j + i];
            }
            for (int i = 0; i < 5; i++) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        /* Iota */
        st[0] ^= KECCAKF_RC[round];
    }
}

static inline void xor_byte_into_state(uint64_t s[25], size_t pos, uint8_t b) {
    s[pos >> 3] ^= ((uint64_t)b) << ((pos & 7U) << 3);
}

static inline uint8_t read_byte_from_state(const uint64_t s[25], size_t pos) {
    return (uint8_t)(s[pos >> 3] >> ((pos & 7U) << 3));
}

static void keccak_init_rate(keccak_ctx *ctx, size_t rate) {
    memset(ctx->s, 0, sizeof(ctx->s));
    ctx->pos = 0;
    ctx->rate = rate;
}

static void keccak_absorb_bytes(keccak_ctx *ctx, const uint8_t *in, size_t len) {
    for (size_t i = 0; i < len; i++) {
        xor_byte_into_state(ctx->s, ctx->pos, in[i]);
        ctx->pos++;
        if (ctx->pos == ctx->rate) {
            keccak_f1600(ctx->s);
            ctx->pos = 0;
        }
    }
}

static void keccak_pad(keccak_ctx *ctx, uint8_t domain_sep) {
    xor_byte_into_state(ctx->s, ctx->pos, domain_sep);
    xor_byte_into_state(ctx->s, ctx->rate - 1U, 0x80U);
    keccak_f1600(ctx->s);
    ctx->pos = 0;
}

void sha3_256_init(keccak_ctx *ctx) {
    keccak_init_rate(ctx, KECCAK_RATE_256);
}

void sha3_256_absorb(keccak_ctx *ctx, const uint8_t *in, size_t len) {
    keccak_absorb_bytes(ctx, in, len);
}

void sha3_256_final(uint8_t out[32], keccak_ctx *ctx) {
    keccak_pad(ctx, 0x06U);
    for (size_t i = 0; i < 32; i++) {
        out[i] = read_byte_from_state(ctx->s, i);
    }
}

void sha3_256_once(uint8_t out[32], const uint8_t *in, size_t len) {
    keccak_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_absorb(&ctx, in, len);
    sha3_256_final(out, &ctx);
}

void shake256_init(keccak_ctx *ctx) {
    keccak_init_rate(ctx, KECCAK_RATE_256);
}

void shake256_absorb(keccak_ctx *ctx, const uint8_t *in, size_t len) {
    keccak_absorb_bytes(ctx, in, len);
}

void shake256_finalize(keccak_ctx *ctx) {
    keccak_pad(ctx, 0x1FU);
}

void shake256_squeeze(uint8_t *out, size_t out_len, keccak_ctx *ctx) {
    for (size_t i = 0; i < out_len; i++) {
        if (ctx->pos == ctx->rate) {
            keccak_f1600(ctx->s);
            ctx->pos = 0;
        }
        out[i] = read_byte_from_state(ctx->s, ctx->pos);
        ctx->pos++;
    }
}

void shake256_once(uint8_t *out, size_t out_len, const uint8_t *in, size_t len) {
    keccak_ctx ctx;
    shake256_init(&ctx);
    shake256_absorb(&ctx, in, len);
    shake256_finalize(&ctx);
    shake256_squeeze(out, out_len, &ctx);
}
