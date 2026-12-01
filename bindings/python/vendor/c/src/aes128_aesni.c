/*
 * Intel AES-NI Accelerated AES-128 (Key Expansion, 1-Block & 4-Block ECB).
 *
 * Compiled with -maes on x86_64; invoked only when runtime CPUID confirms AES-NI.
 * Constant-time hardware instructions, zero lookup tables.
 */

#include "aes128.h"

#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))

#include <wmmintrin.h>

static inline __m128i aes128_expand_assist(__m128i key, __m128i keygened) {
    keygened = _mm_shuffle_epi32(keygened, _MM_SHUFFLE(3, 3, 3, 3));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    return _mm_xor_si128(key, keygened);
}

#define AES128_KEY_STEP(kprev, knext, rcon) \
    do { \
        (knext) = aes128_expand_assist((kprev), _mm_aeskeygenassist_si128((kprev), (rcon))); \
    } while (0)

void aes128_init_aesni(aes128_ctx *ctx, const uint8_t key[16]) {
    __m128i k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10;
    k0 = _mm_loadu_si128((const __m128i *)key);
    AES128_KEY_STEP(k0, k1, 0x01);
    AES128_KEY_STEP(k1, k2, 0x02);
    AES128_KEY_STEP(k2, k3, 0x04);
    AES128_KEY_STEP(k3, k4, 0x08);
    AES128_KEY_STEP(k4, k5, 0x10);
    AES128_KEY_STEP(k5, k6, 0x20);
    AES128_KEY_STEP(k6, k7, 0x40);
    AES128_KEY_STEP(k7, k8, 0x80);
    AES128_KEY_STEP(k8, k9, 0x1b);
    AES128_KEY_STEP(k9, k10, 0x36);

    _mm_storeu_si128((__m128i *)ctx->rk[0],  k0);
    _mm_storeu_si128((__m128i *)ctx->rk[1],  k1);
    _mm_storeu_si128((__m128i *)ctx->rk[2],  k2);
    _mm_storeu_si128((__m128i *)ctx->rk[3],  k3);
    _mm_storeu_si128((__m128i *)ctx->rk[4],  k4);
    _mm_storeu_si128((__m128i *)ctx->rk[5],  k5);
    _mm_storeu_si128((__m128i *)ctx->rk[6],  k6);
    _mm_storeu_si128((__m128i *)ctx->rk[7],  k7);
    _mm_storeu_si128((__m128i *)ctx->rk[8],  k8);
    _mm_storeu_si128((__m128i *)ctx->rk[9],  k9);
    _mm_storeu_si128((__m128i *)ctx->rk[10], k10);
}

void aes128_ecb_encrypt_aesni(const aes128_ctx *ctx, uint8_t out[16], const uint8_t in[16]) {
    __m128i m = _mm_loadu_si128((const __m128i *)in);
    m = _mm_xor_si128(m, _mm_loadu_si128((const __m128i *)ctx->rk[0]));
    m = _mm_aesenc_si128(m, _mm_loadu_si128((const __m128i *)ctx->rk[1]));
    m = _mm_aesenc_si128(m, _mm_loadu_si128((const __m128i *)ctx->rk[2]));
    m = _mm_aesenc_si128(m, _mm_loadu_si128((const __m128i *)ctx->rk[3]));
    m = _mm_aesenc_si128(m, _mm_loadu_si128((const __m128i *)ctx->rk[4]));
    m = _mm_aesenc_si128(m, _mm_loadu_si128((const __m128i *)ctx->rk[5]));
    m = _mm_aesenc_si128(m, _mm_loadu_si128((const __m128i *)ctx->rk[6]));
    m = _mm_aesenc_si128(m, _mm_loadu_si128((const __m128i *)ctx->rk[7]));
    m = _mm_aesenc_si128(m, _mm_loadu_si128((const __m128i *)ctx->rk[8]));
    m = _mm_aesenc_si128(m, _mm_loadu_si128((const __m128i *)ctx->rk[9]));
    m = _mm_aesenclast_si128(m, _mm_loadu_si128((const __m128i *)ctx->rk[10]));
    _mm_storeu_si128((__m128i *)out, m);
}

void aes128_ecb_encrypt_x4_aesni(const aes128_ctx *ctx, uint8_t out[64], const uint8_t in[64]) {
    __m128i rk0 = _mm_loadu_si128((const __m128i *)ctx->rk[0]);
    __m128i b0 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(in + 0)),  rk0);
    __m128i b1 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(in + 16)), rk0);
    __m128i b2 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(in + 32)), rk0);
    __m128i b3 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(in + 48)), rk0);

    for (int r = 1; r < 10; r++) {
        __m128i rk = _mm_loadu_si128((const __m128i *)ctx->rk[r]);
        b0 = _mm_aesenc_si128(b0, rk);
        b1 = _mm_aesenc_si128(b1, rk);
        b2 = _mm_aesenc_si128(b2, rk);
        b3 = _mm_aesenc_si128(b3, rk);
    }

    __m128i rk10 = _mm_loadu_si128((const __m128i *)ctx->rk[10]);
    b0 = _mm_aesenclast_si128(b0, rk10);
    b1 = _mm_aesenclast_si128(b1, rk10);
    b2 = _mm_aesenclast_si128(b2, rk10);
    b3 = _mm_aesenclast_si128(b3, rk10);

    _mm_storeu_si128((__m128i *)(out + 0),  b0);
    _mm_storeu_si128((__m128i *)(out + 16), b1);
    _mm_storeu_si128((__m128i *)(out + 32), b2);
    _mm_storeu_si128((__m128i *)(out + 48), b3);
}

#else
typedef int polaron_aes128_aesni_dummy_t;
#endif
