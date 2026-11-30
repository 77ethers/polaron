/*
 * Constant-time F_251 vector dot-product and leaf-accumulation kernels
 * with runtime AVX2 acceleration and portable C99 fallback.
 */

#ifndef POLARON_ARITH_H
#define POLARON_ARITH_H

#include <stddef.h>
#include <stdint.h>

uint32_t polaron_dot_u8(const uint8_t *a, const uint8_t *b, size_t len);

void polaron_dot_u8_x4(
    uint32_t out[4],
    const uint8_t *a,
    const uint8_t *b0,
    const uint8_t *b1,
    const uint8_t *b2,
    const uint8_t *b3,
    size_t len
);

void polaron_leaf_acc_sign(
    uint32_t *u_acc,
    uint32_t *v_acc,
    const uint8_t *r_vec,
    uint32_t neg_p,
    size_t len
);

void polaron_leaf_acc_verify(
    uint32_t *q_acc,
    const uint8_t *r_vec,
    uint32_t coeff,
    size_t len
);

/*
 * Constant-time oblivious compaction of 136 bytes keeping all bytes < 251
 * in exact original order into out[0..count-1] (count <= 136).
 * Returns total count of valid bytes (< 251) present in `in[0..135]`.
 */
size_t polaron_compact_lt251_136(uint8_t *out, size_t count, const uint8_t in[136]);

#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
uint32_t polaron_dot_u8_avx2(const uint8_t *a, const uint8_t *b, size_t len);
void polaron_dot_u8_x4_avx2(
    uint32_t out[4],
    const uint8_t *a,
    const uint8_t *b0,
    const uint8_t *b1,
    const uint8_t *b2,
    const uint8_t *b3,
    size_t len
);
void polaron_leaf_acc_sign_avx2(
    uint32_t *u_acc,
    uint32_t *v_acc,
    const uint8_t *r_vec,
    uint32_t neg_p,
    size_t len
);
void polaron_leaf_acc_verify_avx2(
    uint32_t *q_acc,
    const uint8_t *r_vec,
    uint32_t coeff,
    size_t len
);
size_t polaron_compact_lt251_136_avx2(uint8_t *out, size_t count, const uint8_t in[136]);
#endif

#endif /* POLARON_ARITH_H */
