/*
 * Standalone FIPS-202 Keccak (SHA3-256 and SHAKE256) in portable C99.
 * Zero external dependencies.
 */

#ifndef POLARON_KECCAK_H
#define POLARON_KECCAK_H

#include <stddef.h>
#include <stdint.h>

#define KECCAK_RATE_256 136U

typedef struct {
    uint64_t s[25];
    size_t pos;
    size_t rate;
} keccak_ctx;

void keccak_f1600(uint64_t st[25]);

void sha3_256_init(keccak_ctx *ctx);
void sha3_256_absorb(keccak_ctx *ctx, const uint8_t *in, size_t len);
void sha3_256_final(uint8_t out[32], keccak_ctx *ctx);
void sha3_256_once(uint8_t out[32], const uint8_t *in, size_t len);

void shake256_init(keccak_ctx *ctx);
void shake256_absorb(keccak_ctx *ctx, const uint8_t *in, size_t len);
void shake256_finalize(keccak_ctx *ctx);
void shake256_squeeze(uint8_t *out, size_t out_len, keccak_ctx *ctx);
void shake256_once(uint8_t *out, size_t out_len, const uint8_t *in, size_t len);

#endif /* POLARON_KECCAK_H */
