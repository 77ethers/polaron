/*
 * x86_64 PCLMULQDQ Accelerated GF(2^136) = F_2[X] / (X^136 + X^5 + X^3 + X^2 + 1).
 *
 * Uses 3-limb Karatsuba (6 pclmulqdq instructions per full 136x136 multiply,
 * 3 pclmulqdq per squaring) and branchless 2-step pentanomial reduction.
 * Compiled with -mpclmul; invoked only when runtime CPUID confirms PCLMULQDQ.
 */

#include "gf2_136.h"

#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))

#include <wmmintrin.h>

static inline gf2_136 reduce_271(uint64_t p0, uint64_t p1, uint64_t p2, uint64_t p3, uint64_t p4) {
    uint64_t h0 = (p2 >> 8) | (p3 << 56);
    uint64_t h1 = (p3 >> 8) | (p4 << 56);
    uint64_t h2 = p4 >> 8;

    uint64_t f0 = h0 ^ (h0 << 2) ^ (h0 << 3) ^ (h0 << 5);
    uint64_t f1 = h1 ^ (h1 << 2) ^ (h1 << 3) ^ (h1 << 5)
                     ^ (h0 >> 62) ^ (h0 >> 61) ^ (h0 >> 59);
    uint64_t f2 = h2 ^ (h2 << 2) ^ (h2 << 3) ^ (h2 << 5)
                     ^ (h1 >> 62) ^ (h1 >> 61) ^ (h1 >> 59);

    uint64_t top = f2 >> 8;
    f0 ^= top ^ (top << 2) ^ (top << 3) ^ (top << 5);

    gf2_136 r;
    r.lo  = p0 ^ f0;
    r.mid = p1 ^ f1;
    r.hi  = (p2 ^ f2) & 0xFFULL;
    return r;
}

static inline void mul_unreduced_pclmul(
    uint64_t out[5],
    gf2_136 a,
    gf2_136 b
) {
    uint64_t a0 = a.lo, a1 = a.mid, a2 = a.hi & 0xFFULL;
    uint64_t b0 = b.lo, b1 = b.mid, b2 = b.hi & 0xFFULL;

    __m128i va01 = _mm_set_epi64x((long long)a1, (long long)a0);
    __m128i vb01 = _mm_set_epi64x((long long)b1, (long long)b0);
    __m128i va2x = _mm_set_epi64x((long long)(a0 ^ a1), (long long)a2);
    __m128i vb2x = _mm_set_epi64x((long long)(b0 ^ b1), (long long)b2);
    __m128i va_c = _mm_set_epi64x((long long)(a1 ^ a2), (long long)(a0 ^ a2));
    __m128i vb_c = _mm_set_epi64x((long long)(b1 ^ b2), (long long)(b0 ^ b2));

    __m128i m0  = _mm_clmulepi64_si128(va01, vb01, 0x00); /* a0 * b0 */
    __m128i m1  = _mm_clmulepi64_si128(va01, vb01, 0x11); /* a1 * b1 */
    __m128i m2  = _mm_clmulepi64_si128(va2x, vb2x, 0x00); /* a2 * b2 */
    __m128i m01 = _mm_clmulepi64_si128(va2x, vb2x, 0x11); /* (a0^a1)*(b0^b1) */
    __m128i m02 = _mm_clmulepi64_si128(va_c, vb_c, 0x00); /* (a0^a2)*(b0^b2) */
    __m128i m12 = _mm_clmulepi64_si128(va_c, vb_c, 0x11); /* (a1^a2)*(b1^b2) */

    __m128i t1 = _mm_xor_si128(_mm_xor_si128(m01, m0), m1);
    __m128i t2 = _mm_xor_si128(_mm_xor_si128(_mm_xor_si128(m02, m0), m2), m1);
    __m128i t3 = _mm_xor_si128(_mm_xor_si128(m12, m1), m2);

    uint64_t m0_l = (uint64_t)_mm_cvtsi128_si64(m0);
    uint64_t m0_h = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(m0, 8));
    uint64_t t1_l = (uint64_t)_mm_cvtsi128_si64(t1);
    uint64_t t1_h = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(t1, 8));
    uint64_t t2_l = (uint64_t)_mm_cvtsi128_si64(t2);
    uint64_t t2_h = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(t2, 8));
    uint64_t t3_l = (uint64_t)_mm_cvtsi128_si64(t3);
    uint64_t t3_h = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(t3, 8));
    uint64_t m2_l = (uint64_t)_mm_cvtsi128_si64(m2);

    out[0] = m0_l;
    out[1] = m0_h ^ t1_l;
    out[2] = t1_h ^ t2_l;
    out[3] = t2_h ^ t3_l;
    out[4] = t3_h ^ m2_l;
}

gf2_136 gf2_136_mul_pclmul(gf2_136 a, gf2_136 b) {
    uint64_t p[5];
    mul_unreduced_pclmul(p, a, b);
    return reduce_271(p[0], p[1], p[2], p[3], p[4]);
}

gf2_136 gf2_136_sq_pclmul(gf2_136 a) {
    __m128i va01 = _mm_set_epi64x((long long)a.mid, (long long)a.lo);
    __m128i va2  = _mm_set_epi64x(0, (long long)(a.hi & 0xFFULL));

    __m128i s0 = _mm_clmulepi64_si128(va01, va01, 0x00);
    __m128i s1 = _mm_clmulepi64_si128(va01, va01, 0x11);
    __m128i s2 = _mm_clmulepi64_si128(va2,  va2,  0x00);

    uint64_t p0 = (uint64_t)_mm_cvtsi128_si64(s0);
    uint64_t p1 = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(s0, 8));
    uint64_t p2 = (uint64_t)_mm_cvtsi128_si64(s1);
    uint64_t p3 = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(s1, 8));
    uint64_t p4 = (uint64_t)_mm_cvtsi128_si64(s2);

    return reduce_271(p0, p1, p2, p3, p4);
}

void gf2_136_mul_batch_pclmul(gf2_136 *out, const gf2_136 *a, const gf2_136 *b, size_t count) {
    for (size_t i = 0; i < count; i++) {
        uint64_t p[5];
        mul_unreduced_pclmul(p, a[i], b[i]);
        out[i] = reduce_271(p[0], p[1], p[2], p[3], p[4]);
    }
}

gf2_136 gf2_136_inner_prod_pclmul(const gf2_136 *a, const gf2_136 *b, size_t count) {
    uint64_t acc[5] = {0, 0, 0, 0, 0};
    for (size_t i = 0; i < count; i++) {
        uint64_t p[5];
        mul_unreduced_pclmul(p, a[i], b[i]);
        acc[0] ^= p[0];
        acc[1] ^= p[1];
        acc[2] ^= p[2];
        acc[3] ^= p[3];
        acc[4] ^= p[4];
    }
    return reduce_271(acc[0], acc[1], acc[2], acc[3], acc[4]);
}

#else
typedef int polaron_gf2_136_pclmul_dummy_t;
#endif
