/*
 * 4-Way Parallel FIPS-202 Sponge (SHA3-256 and SHAKE256) with runtime AVX2
 * dispatch and portable C99 fallback.
 */

#include "keccak_x4.h"
#include "cpu_features.h"
#include <string.h>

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

static void keccak_f1600_x4_portable(uint64_t st[25 * 4]) {
    uint64_t lane_st[25];
    for (size_t k = 0; k < 4; k++) {
        for (size_t i = 0; i < 25; i++) {
            lane_st[i] = st[4U * i + k];
        }
        keccak_f1600(lane_st);
        for (size_t i = 0; i < 25; i++) {
            st[4U * i + k] = lane_st[i];
        }
    }
}

void keccak_f1600_x4(uint64_t st[25 * 4]) {
#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (polaron_cpu_features() & POLARON_CPU_AVX2) {
        keccak_f1600_x4_avx2(st);
        return;
    }
#endif
    keccak_f1600_x4_portable(st);
}

static inline void xor_byte_x4_same(uint64_t s[25 * 4], size_t pos, uint8_t b) {
    uint64_t v = ((uint64_t)b) << ((pos & 7U) << 3);
    size_t base = (pos >> 3) << 2;
    s[base + 0] ^= v;
    s[base + 1] ^= v;
    s[base + 2] ^= v;
    s[base + 3] ^= v;
}

static inline void xor_byte_x4(
    uint64_t s[25 * 4], size_t pos,
    uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3
) {
    unsigned int sh = (unsigned int)((pos & 7U) << 3);
    size_t base = (pos >> 3) << 2;
    s[base + 0] ^= ((uint64_t)b0) << sh;
    s[base + 1] ^= ((uint64_t)b1) << sh;
    s[base + 2] ^= ((uint64_t)b2) << sh;
    s[base + 3] ^= ((uint64_t)b3) << sh;
}

static inline uint8_t read_byte_x4(const uint64_t s[25 * 4], size_t pos, size_t lane) {
    return (uint8_t)(s[((pos >> 3) << 2) + lane] >> ((pos & 7U) << 3));
}

static void keccak_x4_init_rate(keccak_x4_ctx *ctx, size_t rate) {
    memset(ctx->s, 0, sizeof(ctx->s));
    ctx->pos = 0;
    ctx->rate = rate;
}

static void keccak_x4_absorb_same_bytes(keccak_x4_ctx *ctx, const uint8_t *in, size_t len) {
    if (len == 0) return;
    size_t pos = ctx->pos;
    size_t rate = ctx->rate;

    while (len > 0 && (pos & 7U) != 0) {
        xor_byte_x4_same(ctx->s, pos, *in++);
        pos++;
        len--;
        if (pos == rate) {
            keccak_f1600_x4(ctx->s);
            pos = 0;
        }
    }

    while (len >= 8U) {
        uint64_t w = load64_le(in);
        size_t base = (pos >> 3) << 2;
        ctx->s[base + 0] ^= w;
        ctx->s[base + 1] ^= w;
        ctx->s[base + 2] ^= w;
        ctx->s[base + 3] ^= w;
        in += 8U;
        len -= 8U;
        pos += 8U;
        if (pos == rate) {
            keccak_f1600_x4(ctx->s);
            pos = 0;
        }
    }

    while (len > 0) {
        xor_byte_x4_same(ctx->s, pos, *in++);
        pos++;
        len--;
        if (pos == rate) {
            keccak_f1600_x4(ctx->s);
            pos = 0;
        }
    }

    ctx->pos = pos;
}

static void keccak_x4_absorb_bytes(
    keccak_x4_ctx *ctx,
    const uint8_t *in0,
    const uint8_t *in1,
    const uint8_t *in2,
    const uint8_t *in3,
    size_t len
) {
    if (len == 0) return;
    size_t pos = ctx->pos;
    size_t rate = ctx->rate;

    while (len > 0 && (pos & 7U) != 0) {
        xor_byte_x4(ctx->s, pos, *in0++, *in1++, *in2++, *in3++);
        pos++;
        len--;
        if (pos == rate) {
            keccak_f1600_x4(ctx->s);
            pos = 0;
        }
    }

    while (len >= 8U) {
        if (pos == 0 && len >= rate) {
            size_t words = rate >> 3;
            for (size_t w = 0; w < words; w++) {
                size_t base = w << 2;
                ctx->s[base + 0] ^= load64_le(in0 + w * 8U);
                ctx->s[base + 1] ^= load64_le(in1 + w * 8U);
                ctx->s[base + 2] ^= load64_le(in2 + w * 8U);
                ctx->s[base + 3] ^= load64_le(in3 + w * 8U);
            }
            in0 += rate; in1 += rate; in2 += rate; in3 += rate;
            len -= rate;
            keccak_f1600_x4(ctx->s);
        } else {
            size_t base = (pos >> 3) << 2;
            ctx->s[base + 0] ^= load64_le(in0);
            ctx->s[base + 1] ^= load64_le(in1);
            ctx->s[base + 2] ^= load64_le(in2);
            ctx->s[base + 3] ^= load64_le(in3);
            in0 += 8U; in1 += 8U; in2 += 8U; in3 += 8U;
            len -= 8U;
            pos += 8U;
            if (pos == rate) {
                keccak_f1600_x4(ctx->s);
                pos = 0;
            }
        }
    }

    while (len > 0) {
        xor_byte_x4(ctx->s, pos, *in0++, *in1++, *in2++, *in3++);
        pos++;
        len--;
        if (pos == rate) {
            keccak_f1600_x4(ctx->s);
            pos = 0;
        }
    }

    ctx->pos = pos;
}

static void keccak_x4_pad(keccak_x4_ctx *ctx, uint8_t domain_sep) {
    xor_byte_x4_same(ctx->s, ctx->pos, domain_sep);
    xor_byte_x4_same(ctx->s, ctx->rate - 1U, 0x80U);
    keccak_f1600_x4(ctx->s);
    ctx->pos = 0;
}

void sha3_256_x4_init(keccak_x4_ctx *ctx) {
    keccak_x4_init_rate(ctx, KECCAK_RATE_256);
}

void sha3_256_x4_absorb_same(keccak_x4_ctx *ctx, const uint8_t *in, size_t len) {
    keccak_x4_absorb_same_bytes(ctx, in, len);
}

void sha3_256_x4_absorb(
    keccak_x4_ctx *ctx,
    const uint8_t *in0,
    const uint8_t *in1,
    const uint8_t *in2,
    const uint8_t *in3,
    size_t len
) {
    keccak_x4_absorb_bytes(ctx, in0, in1, in2, in3, len);
}

void sha3_256_x4_final(
    uint8_t out0[32],
    uint8_t out1[32],
    uint8_t out2[32],
    uint8_t out3[32],
    keccak_x4_ctx *ctx
) {
    keccak_x4_pad(ctx, 0x06U);
    for (size_t w = 0; w < 4; w++) {
        store64_le(out0 + w * 8U, ctx->s[4U * w + 0]);
        store64_le(out1 + w * 8U, ctx->s[4U * w + 1]);
        store64_le(out2 + w * 8U, ctx->s[4U * w + 2]);
        store64_le(out3 + w * 8U, ctx->s[4U * w + 3]);
    }
}

void shake256_x4_init(keccak_x4_ctx *ctx) {
    keccak_x4_init_rate(ctx, KECCAK_RATE_256);
}

void shake256_x4_absorb_same(keccak_x4_ctx *ctx, const uint8_t *in, size_t len) {
    keccak_x4_absorb_same_bytes(ctx, in, len);
}

void shake256_x4_absorb(
    keccak_x4_ctx *ctx,
    const uint8_t *in0,
    const uint8_t *in1,
    const uint8_t *in2,
    const uint8_t *in3,
    size_t len
) {
    keccak_x4_absorb_bytes(ctx, in0, in1, in2, in3, len);
}

void shake256_x4_finalize(keccak_x4_ctx *ctx) {
    keccak_x4_pad(ctx, 0x1FU);
}

void shake256_x4_squeeze(
    uint8_t *out0,
    uint8_t *out1,
    uint8_t *out2,
    uint8_t *out3,
    size_t out_len,
    keccak_x4_ctx *ctx
) {
    if (out_len == 0) return;
    size_t pos = ctx->pos;
    size_t rate = ctx->rate;

    while (out_len > 0 && (pos & 7U) != 0) {
        if (pos == rate) {
            keccak_f1600_x4(ctx->s);
            pos = 0;
        }
        *out0++ = read_byte_x4(ctx->s, pos, 0);
        *out1++ = read_byte_x4(ctx->s, pos, 1);
        *out2++ = read_byte_x4(ctx->s, pos, 2);
        *out3++ = read_byte_x4(ctx->s, pos, 3);
        pos++;
        out_len--;
    }

    while (out_len >= 8U) {
        if (pos == rate) {
            keccak_f1600_x4(ctx->s);
            pos = 0;
        }
        if (pos == 0 && out_len >= rate) {
            size_t words = rate >> 3;
            for (size_t w = 0; w < words; w++) {
                size_t base = w << 2;
                store64_le(out0 + w * 8U, ctx->s[base + 0]);
                store64_le(out1 + w * 8U, ctx->s[base + 1]);
                store64_le(out2 + w * 8U, ctx->s[base + 2]);
                store64_le(out3 + w * 8U, ctx->s[base + 3]);
            }
            out0 += rate; out1 += rate; out2 += rate; out3 += rate;
            out_len -= rate;
            pos = rate;
        } else {
            size_t base = (pos >> 3) << 2;
            store64_le(out0, ctx->s[base + 0]);
            store64_le(out1, ctx->s[base + 1]);
            store64_le(out2, ctx->s[base + 2]);
            store64_le(out3, ctx->s[base + 3]);
            out0 += 8U; out1 += 8U; out2 += 8U; out3 += 8U;
            out_len -= 8U;
            pos += 8U;
        }
    }

    while (out_len > 0) {
        if (pos == rate) {
            keccak_f1600_x4(ctx->s);
            pos = 0;
        }
        *out0++ = read_byte_x4(ctx->s, pos, 0);
        *out1++ = read_byte_x4(ctx->s, pos, 1);
        *out2++ = read_byte_x4(ctx->s, pos, 2);
        *out3++ = read_byte_x4(ctx->s, pos, 3);
        pos++;
        out_len--;
    }

    ctx->pos = pos;
}

void keccak_x4_extract_lane(keccak_ctx *dst, const keccak_x4_ctx *src, size_t lane) {
    for (size_t i = 0; i < 25; i++) {
        dst->s[i] = src->s[4U * i + lane];
    }
    dst->pos = src->pos;
    dst->rate = src->rate;
}
