/*
 * AVX2 Constant-Time F_251 Dot-Product & Leaf-Accumulation Kernels.
 *
 * All inputs are in [0, 250]. Unpacked uint8 -> int16 products are <= 62,500
 * and adjacent-pair sums in vpmaddwd are <= 125,000, so up to 17,000+ elements
 * accumulate cleanly into int32 lanes with zero overflow.
 */

#include "polaron_arith.h"

#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))

#include <immintrin.h>

static inline uint32_t hsum_epi32_avx2(__m256i v) {
    __m128i lo = _mm256_castsi256_si128(v);
    __m128i hi = _mm256_extracti128_si256(v, 1);
    __m128i sum = _mm_add_epi32(lo, hi);
    sum = _mm_add_epi32(sum, _mm_srli_si128(sum, 8));
    sum = _mm_add_epi32(sum, _mm_srli_si128(sum, 4));
    return (uint32_t)_mm_cvtsi128_si32(sum);
}

uint32_t polaron_dot_u8_avx2(const uint8_t *a, const uint8_t *b, size_t len) {
    __m256i acc0 = _mm256_setzero_si256();
    __m256i acc1 = _mm256_setzero_si256();
    size_t i = 0;

    for (; i + 32U <= len; i += 32U) {
        __m256i va0 = _mm256_cvtepu8_epi16(_mm_loadu_si128((const __m128i *)(a + i)));
        __m256i vb0 = _mm256_cvtepu8_epi16(_mm_loadu_si128((const __m128i *)(b + i)));
        __m256i va1 = _mm256_cvtepu8_epi16(_mm_loadu_si128((const __m128i *)(a + i + 16U)));
        __m256i vb1 = _mm256_cvtepu8_epi16(_mm_loadu_si128((const __m128i *)(b + i + 16U)));
        acc0 = _mm256_add_epi32(acc0, _mm256_madd_epi16(va0, vb0));
        acc1 = _mm256_add_epi32(acc1, _mm256_madd_epi16(va1, vb1));
    }
    for (; i + 16U <= len; i += 16U) {
        __m256i va = _mm256_cvtepu8_epi16(_mm_loadu_si128((const __m128i *)(a + i)));
        __m256i vb = _mm256_cvtepu8_epi16(_mm_loadu_si128((const __m128i *)(b + i)));
        acc0 = _mm256_add_epi32(acc0, _mm256_madd_epi16(va, vb));
    }

    uint32_t sum = hsum_epi32_avx2(_mm256_add_epi32(acc0, acc1));
    for (; i < len; i++) {
        sum += (uint32_t)a[i] * (uint32_t)b[i];
    }
    return sum;
}

void polaron_dot_u8_x4_avx2(
    uint32_t out[4],
    const uint8_t *a,
    const uint8_t *b0,
    const uint8_t *b1,
    const uint8_t *b2,
    const uint8_t *b3,
    size_t len
) {
    __m256i acc0 = _mm256_setzero_si256();
    __m256i acc1 = _mm256_setzero_si256();
    __m256i acc2 = _mm256_setzero_si256();
    __m256i acc3 = _mm256_setzero_si256();
    size_t i = 0;

    for (; i + 16U <= len; i += 16U) {
        __m256i va = _mm256_cvtepu8_epi16(_mm_loadu_si128((const __m128i *)(a + i)));
        __m256i v0 = _mm256_cvtepu8_epi16(_mm_loadu_si128((const __m128i *)(b0 + i)));
        __m256i v1 = _mm256_cvtepu8_epi16(_mm_loadu_si128((const __m128i *)(b1 + i)));
        __m256i v2 = _mm256_cvtepu8_epi16(_mm_loadu_si128((const __m128i *)(b2 + i)));
        __m256i v3 = _mm256_cvtepu8_epi16(_mm_loadu_si128((const __m128i *)(b3 + i)));
        acc0 = _mm256_add_epi32(acc0, _mm256_madd_epi16(va, v0));
        acc1 = _mm256_add_epi32(acc1, _mm256_madd_epi16(va, v1));
        acc2 = _mm256_add_epi32(acc2, _mm256_madd_epi16(va, v2));
        acc3 = _mm256_add_epi32(acc3, _mm256_madd_epi16(va, v3));
    }

    uint32_t s0 = hsum_epi32_avx2(acc0);
    uint32_t s1 = hsum_epi32_avx2(acc1);
    uint32_t s2 = hsum_epi32_avx2(acc2);
    uint32_t s3 = hsum_epi32_avx2(acc3);

    for (; i < len; i++) {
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

void polaron_leaf_acc_sign_avx2(
    uint32_t *u_acc,
    uint32_t *v_acc,
    const uint8_t *r_vec,
    uint32_t neg_p,
    size_t len
) {
    __m256i vneg_p = _mm256_set1_epi32((int)neg_p);
    size_t i = 0;
    for (; i + 8U <= len; i += 8U) {
        __m128i raw = _mm_loadl_epi64((const __m128i *)(r_vec + i));
        __m256i rv = _mm256_cvtepu8_epi32(raw);
        __m256i u = _mm256_loadu_si256((const __m256i *)(u_acc + i));
        __m256i v = _mm256_loadu_si256((const __m256i *)(v_acc + i));
        u = _mm256_add_epi32(u, rv);
        v = _mm256_add_epi32(v, _mm256_mullo_epi32(rv, vneg_p));
        _mm256_storeu_si256((__m256i *)(u_acc + i), u);
        _mm256_storeu_si256((__m256i *)(v_acc + i), v);
    }
    for (; i < len; i++) {
        uint32_t rv = r_vec[i];
        u_acc[i] += rv;
        v_acc[i] += neg_p * rv;
    }
}

void polaron_leaf_acc_verify_avx2(
    uint32_t *q_acc,
    const uint8_t *r_vec,
    uint32_t coeff,
    size_t len
) {
    __m256i vcoeff = _mm256_set1_epi32((int)coeff);
    size_t i = 0;
    for (; i + 8U <= len; i += 8U) {
        __m128i raw = _mm_loadl_epi64((const __m128i *)(r_vec + i));
        __m256i rv = _mm256_cvtepu8_epi32(raw);
        __m256i q = _mm256_loadu_si256((const __m256i *)(q_acc + i));
        q = _mm256_add_epi32(q, _mm256_mullo_epi32(rv, vcoeff));
        _mm256_storeu_si256((__m256i *)(q_acc + i), q);
    }
    for (; i < len; i++) {
        q_acc[i] += coeff * (uint32_t)r_vec[i];
    }
}

#else
typedef int polaron_arith_avx2_dummy_t;
#endif
