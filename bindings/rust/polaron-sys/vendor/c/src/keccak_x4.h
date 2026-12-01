/*
 * 4-Way Parallel FIPS-202 Keccak-f[1600] (SHA3-256 and SHAKE256).
 *
 * Uses AVX2 (4 x uint64_t lane-interleaved) when available at runtime,
 * with a clean portable C99 fallback when AVX2 is disabled or unavailable.
 */

#ifndef POLARON_KECCAK_X4_H
#define POLARON_KECCAK_X4_H

#include "keccak.h"
#include <stddef.h>
#include <stdint.h>

typedef struct {
    /* Lane-interleaved state: s[4 * lane + k] is lane `lane` of instance k (0..3). */
    uint64_t s[25 * 4];
    size_t pos;
    size_t rate;
} keccak_x4_ctx;

/* Core 4-way permutation (runtime-dispatched to AVX2 or portable C99). */
void keccak_f1600_x4(uint64_t st[25 * 4]);

#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
void keccak_f1600_x4_avx2(uint64_t st[25 * 4]);
#endif

/* Streaming 4-way SHA3-256 */
void sha3_256_x4_init(keccak_x4_ctx *ctx);
void sha3_256_x4_absorb_same(keccak_x4_ctx *ctx, const uint8_t *in, size_t len);
void sha3_256_x4_absorb(
    keccak_x4_ctx *ctx,
    const uint8_t *in0,
    const uint8_t *in1,
    const uint8_t *in2,
    const uint8_t *in3,
    size_t len
);
void sha3_256_x4_final(
    uint8_t out0[32],
    uint8_t out1[32],
    uint8_t out2[32],
    uint8_t out3[32],
    keccak_x4_ctx *ctx
);

/* Streaming 4-way SHAKE256 */
void shake256_x4_init(keccak_x4_ctx *ctx);
void shake256_x4_absorb_same(keccak_x4_ctx *ctx, const uint8_t *in, size_t len);
void shake256_x4_absorb(
    keccak_x4_ctx *ctx,
    const uint8_t *in0,
    const uint8_t *in1,
    const uint8_t *in2,
    const uint8_t *in3,
    size_t len
);
void shake256_x4_finalize(keccak_x4_ctx *ctx);
void shake256_x4_squeeze(
    uint8_t *out0,
    uint8_t *out1,
    uint8_t *out2,
    uint8_t *out3,
    size_t out_len,
    keccak_x4_ctx *ctx
);

/* Extract a single lane (0..3) from a finalized keccak_x4_ctx into scalar keccak_ctx. */
void keccak_x4_extract_lane(keccak_ctx *dst, const keccak_x4_ctx *src, size_t lane);

#endif /* POLARON_KECCAK_X4_H */
