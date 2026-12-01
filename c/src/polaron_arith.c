/*
 * Portable C99 fallback and runtime AVX2 dispatch for F_251 vector kernels.
 */

#include "polaron_arith.h"
#include "cpu_features.h"
#include "polaron.h"
#include <string.h>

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

size_t polaron_compact_lt251_136(uint8_t *out, size_t count, const uint8_t in[136]) {
    if (!in) return 0;
#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (polaron_cpu_features() & POLARON_CPU_AVX2) {
        return polaron_compact_lt251_136_avx2(out, count, in);
    }
#endif
    /* Max read index at stage k=7 (step=128) is j + step = 135 + 128 = 263 < 264. */
    uint8_t val_buf[2][264];
    uint8_t ok_buf[2][264];
    uint8_t sh_buf[2][264];
    memset(val_buf, 0, sizeof(val_buf));
    memset(ok_buf, 0, sizeof(ok_buf));
    memset(sh_buf, 0, sizeof(sh_buf));

    uint8_t rej = 0;
    for (size_t i = 0; i < 136U; i++) {
        uint8_t v = in[i];
        uint8_t is_ok = (uint8_t)(((uint32_t)v - 251U) >> 31);
        val_buf[0][i] = v;
        ok_buf[0][i]  = (uint8_t)(0U - is_ok);
        sh_buf[0][i]  = rej;
        rej = (uint8_t)(rej + (1U - is_ok));
    }

    /* All 8 radix-2 stages (d = 1, 2, 4, 8, 16, 32, 64, 128) handle 0..136 rejections. */
    unsigned int cur = 0;
    for (unsigned int k = 0; k < 8U; k++) {
        size_t step = (size_t)1U << k;
        unsigned int nxt = cur ^ 1U;
        const uint8_t *va = val_buf[cur], *oa = ok_buf[cur], *sa = sh_buf[cur];
        uint8_t *vb = val_buf[nxt], *ob = ok_buf[nxt], *sb = sh_buf[nxt];
        for (size_t j = 0; j < 136U; j++) {
            uint8_t mv0 = (uint8_t)(0U - ((sa[j] >> k) & 1U));
            uint8_t mv1 = (uint8_t)(0U - ((sa[j + step] >> k) & 1U));
            uint8_t m_stay = (uint8_t)(oa[j] & (uint8_t)~mv0);
            uint8_t m_arr  = (uint8_t)(oa[j + step] & mv1);
            vb[j] = (uint8_t)((va[j] & m_stay) | (va[j + step] & m_arr));
            sb[j] = (uint8_t)((sa[j] & m_stay) | (sa[j + step] & m_arr));
            ob[j] = (uint8_t)(m_stay | m_arr);
        }
        cur = nxt;
    }

    if (count > 136U) count = 136U;
    if (count > 0 && out != NULL) {
        memcpy(out, val_buf[cur], count);
    }
    polaron_zeroize(val_buf, sizeof(val_buf));
    polaron_zeroize(ok_buf, sizeof(ok_buf));
    polaron_zeroize(sh_buf, sizeof(sh_buf));
    return (size_t)(136U - rej);
}
