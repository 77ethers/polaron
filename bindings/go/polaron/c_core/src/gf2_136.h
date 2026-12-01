/*
 * Constant-Time Binary Extension Field GF(2^136) Arithmetic.
 *
 * Field polynomial: P(X) = X^136 + X^5 + X^3 + X^2 + 1 (irreducible over F_2).
 * Normative extension field for Polaron-128s (Pauli-exclusion F_2 crystal).
 *
 * Uses x86_64 PCLMULQDQ carryless multiplication when detected at runtime,
 * with a branchless, lookup-free constant-time C99 fallback.
 */

#ifndef POLARON_GF2_136_H
#define POLARON_GF2_136_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t lo;   /* bits 0..63   */
    uint64_t mid;  /* bits 64..127 */
    uint64_t hi;   /* bits 128..135 (upper 56 bits always 0) */
} gf2_136;

static inline gf2_136 gf2_136_add(gf2_136 a, gf2_136 b) {
    gf2_136 r;
    r.lo  = a.lo  ^ b.lo;
    r.mid = a.mid ^ b.mid;
    r.hi  = (a.hi ^ b.hi) & 0xFFULL;
    return r;
}

static inline gf2_136 gf2_136_from_bytes(const uint8_t in[17]) {
    gf2_136 r;
    r.lo  = ((uint64_t)in[0])       | ((uint64_t)in[1] << 8)  |
            ((uint64_t)in[2] << 16) | ((uint64_t)in[3] << 24) |
            ((uint64_t)in[4] << 32) | ((uint64_t)in[5] << 40) |
            ((uint64_t)in[6] << 48) | ((uint64_t)in[7] << 56);
    r.mid = ((uint64_t)in[8])        | ((uint64_t)in[9] << 8)  |
            ((uint64_t)in[10] << 16) | ((uint64_t)in[11] << 24) |
            ((uint64_t)in[12] << 32) | ((uint64_t)in[13] << 40) |
            ((uint64_t)in[14] << 48) | ((uint64_t)in[15] << 56);
    r.hi  = (uint64_t)in[16];
    return r;
}

static inline void gf2_136_to_bytes(uint8_t out[17], gf2_136 a) {
    for (size_t i = 0; i < 8; i++) {
        out[i]      = (uint8_t)(a.lo  >> (i * 8U));
        out[8U + i] = (uint8_t)(a.mid >> (i * 8U));
    }
    out[16] = (uint8_t)(a.hi & 0xFFULL);
}

/* Field multiplication and squaring (runtime-dispatched PCLMULQDQ / portable C99). */
gf2_136 gf2_136_mul(gf2_136 a, gf2_136 b);
gf2_136 gf2_136_sq(gf2_136 a);

/* Batch multiplication and inner product (amortizes dispatch across loops). */
void gf2_136_mul_batch(gf2_136 *out, const gf2_136 *a, const gf2_136 *b, size_t count);
gf2_136 gf2_136_inner_prod(const gf2_136 *a, const gf2_136 *b, size_t count);

#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
gf2_136 gf2_136_mul_pclmul(gf2_136 a, gf2_136 b);
gf2_136 gf2_136_sq_pclmul(gf2_136 a);
void gf2_136_mul_batch_pclmul(gf2_136 *out, const gf2_136 *a, const gf2_136 *b, size_t count);
gf2_136 gf2_136_inner_prod_pclmul(const gf2_136 *a, const gf2_136 *b, size_t count);
#endif

#endif /* POLARON_GF2_136_H */
