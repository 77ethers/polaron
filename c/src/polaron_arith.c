/*
 * Portable C99 fallback and runtime AVX2 dispatch for F_251 vector kernels.
 */

#include "polaron_arith.h"
#include "cpu_features.h"

uint32_t polaron_dot_u8(const uint8_t *a, const uint8_t *b, size_t len) {
#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (polaron_cpu_features() & POLARON_CPU_AVX2) {
        return polaron_dot_u8_avx2(a, b, len);
    }
#endif
    uint32_t sum = 0;
    for (size_t i = 0; i < len; i++) {
        sum += (uint32_t)a[i] * (uint32_t)b[i];
    }
    return sum;
}

void polaron_dot_u8_x4(
    uint32_t out[4],
    const uint8_t *a,
    const uint8_t *b0,
    const uint8_t *b1,
    const uint8_t *b2,
    const uint8_t *b3,
    size_t len
) {
#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (polaron_cpu_features() & POLARON_CPU_AVX2) {
        polaron_dot_u8_x4_avx2(out, a, b0, b1, b2, b3, len);
        return;
    }
#endif
    uint32_t s0 = 0, s1 = 0, s2 = 0, s3 = 0;
    for (size_t i = 0; i < len; i++) {
        uint32_t ai = a[i];
        s0 += ai * (uint32_t)b0[i];
        s1 += ai * (uint32_t)b1[i];
        s2 += ai * (uint32_t)b2[i];
        s3 += ai * (uint32_t)b3[i];
    }
    out[0] = s0;
    out[1] = s1;
    out[2] = s2;
    out[3] = s3;
}

void polaron_leaf_acc_sign(
    uint32_t *u_acc,
    uint32_t *v_acc,
    const uint8_t *r_vec,
    uint32_t neg_p,
    size_t len
) {
#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (polaron_cpu_features() & POLARON_CPU_AVX2) {
        polaron_leaf_acc_sign_avx2(u_acc, v_acc, r_vec, neg_p, len);
        return;
    }
#endif
    for (size_t i = 0; i < len; i++) {
        uint32_t rv = r_vec[i];
        u_acc[i] += rv;
        v_acc[i] += neg_p * rv;
    }
}

void polaron_leaf_acc_verify(
    uint32_t *q_acc,
    const uint8_t *r_vec,
    uint32_t coeff,
    size_t len
) {
#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (polaron_cpu_features() & POLARON_CPU_AVX2) {
        polaron_leaf_acc_verify_avx2(q_acc, r_vec, coeff, len);
        return;
    }
#endif
    for (size_t i = 0; i < len; i++) {
        q_acc[i] += coeff * (uint32_t)r_vec[i];
    }
}
