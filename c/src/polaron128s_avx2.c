/*
 * AVX2 Accelerated Public 8-Bit Four-Russians Row Combination for Polaron-128s.
 *
 * Combines each 32-byte (256-axis) public crystal row with 256 public gamma_k
 * coefficients in GF(2^136) using an L2-resident 8-bit lookup table
 * t8[32][256][4] (32 loads + 32 vpxor per row across 4 independent accumulators).
 * Operates strictly on PUBLIC inputs (crystal J/H and gamma_k).
 *
 * Compiled with -mavx2 on x86_64; invoked only when runtime CPUID confirms AVX2.
 */

#include "gf2_136.h"
#include <stddef.h>
#include <stdint.h>

#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))

#include <immintrin.h>

void polaron128s_combine_gamma_avx2(
    gf2_136 *out,
    const uint8_t *rows_32b,
    size_t nrows,
    uint64_t t8[32][256][4]
) {
    for (size_t r = 0; r < nrows; r++) {
        const uint8_t *p = rows_32b + r * 32U;
        __m256i a0 = _mm256_loadu_si256((const __m256i *)t8[0][p[0]]);
        __m256i a1 = _mm256_loadu_si256((const __m256i *)t8[1][p[1]]);
        __m256i a2 = _mm256_loadu_si256((const __m256i *)t8[2][p[2]]);
        __m256i a3 = _mm256_loadu_si256((const __m256i *)t8[3][p[3]]);

        for (size_t b = 4; b < 32; b += 4) {
            a0 = _mm256_xor_si256(a0, _mm256_loadu_si256((const __m256i *)t8[b + 0][p[b + 0]]));
            a1 = _mm256_xor_si256(a1, _mm256_loadu_si256((const __m256i *)t8[b + 1][p[b + 1]]));
            a2 = _mm256_xor_si256(a2, _mm256_loadu_si256((const __m256i *)t8[b + 2][p[b + 2]]));
            a3 = _mm256_xor_si256(a3, _mm256_loadu_si256((const __m256i *)t8[b + 3][p[b + 3]]));
        }

        __m256i acc = _mm256_xor_si256(_mm256_xor_si256(a0, a1), _mm256_xor_si256(a2, a3));
        uint64_t tmp[4];
        _mm256_storeu_si256((__m256i *)tmp, acc);
        out[r].lo  = tmp[0];
        out[r].mid = tmp[1];
        out[r].hi  = tmp[2];
    }
}

#else
typedef int polaron128s_avx2_dummy_t;
#endif
