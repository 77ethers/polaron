/*
 * Constant-Time AES-128 (ECB, 4-Way Batched ECB, and CTR PRG).
 *
 * Uses Intel AES-NI when detected at runtime on x86_64, and falls back to a
 * 100% constant-time bitsliced C99 implementation (zero S-box lookup tables)
 * on all other platforms or when compiled with -DPOLARON_NO_SIMD.
 *
 * Designed as the GGM tree / leaf PRG building block for Polaron-128s and
 * future AES-accelerated profiles.
 */

#ifndef POLARON_AES128_H
#define POLARON_AES128_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t rk[11][16]; /* 11 standard 128-bit FIPS-197 round keys */
} aes128_ctx;

/* Expand 16-byte AES-128 key into 11 round keys (constant-time). */
void aes128_init(aes128_ctx *ctx, const uint8_t key[16]);

/* Encrypt a single 16-byte block under `ctx`. */
void aes128_ecb_encrypt(const aes128_ctx *ctx, uint8_t out[16], const uint8_t in[16]);

/* Encrypt 4 independent 16-byte blocks in parallel (saturates AES-NI / bitslice). */
void aes128_ecb_encrypt_x4(const aes128_ctx *ctx, uint8_t out[64], const uint8_t in[64]);

/*
 * AES-128-CTR PRG: produces `out_len` pseudorandom bytes by encrypting
 * counter blocks where the low 32-bit little-endian counter word increments
 * from the initial value in `iv[0..15]`.
 */
void aes128_ctr_prg(const aes128_ctx *ctx, const uint8_t iv[16], uint8_t *out, size_t out_len);

#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
void aes128_init_aesni(aes128_ctx *ctx, const uint8_t key[16]);
void aes128_ecb_encrypt_aesni(const aes128_ctx *ctx, uint8_t out[16], const uint8_t in[16]);
void aes128_ecb_encrypt_x4_aesni(const aes128_ctx *ctx, uint8_t out[64], const uint8_t in[64]);
#endif

#endif /* POLARON_AES128_H */
