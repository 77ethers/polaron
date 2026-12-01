/*
 * Standalone FIPS 180-4 SHA-512 in portable constant-time C99.
 * Zero external dependencies; used internally by RFC 8032 Ed25519.
 */

#ifndef POLARON_SHA512_H
#define POLARON_SHA512_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t h[8];
    uint8_t  buf[128];
    size_t   buf_len;
    uint64_t total_lo;
    uint64_t total_hi;
} sha512_ctx;

void sha512_init(sha512_ctx *ctx);
void sha512_update(sha512_ctx *ctx, const uint8_t *data, size_t len);
void sha512_final(uint8_t out[64], sha512_ctx *ctx);
void sha512_once(uint8_t out[64], const uint8_t *data, size_t len);

#endif /* POLARON_SHA512_H */
