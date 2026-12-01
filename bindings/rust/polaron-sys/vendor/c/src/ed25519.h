/*
 * Standalone Constant-Time RFC 8032 Ed25519 in Portable C99.
 * Zero external dependencies; used internally by Polaron hybrid composites.
 */

#ifndef POLARON_ED25519_H
#define POLARON_ED25519_H

#include <stddef.h>
#include <stdint.h>

#define ED25519_SK_SEED_BYTES 32U
#define ED25519_PK_BYTES      32U
#define ED25519_SIG_BYTES     64U

/* Derive 32-byte Ed25519 public key from 32-byte RFC 8032 private seed. */
void ed25519_keygen_seed(uint8_t pk[ED25519_PK_BYTES], const uint8_t sk_seed[ED25519_SK_SEED_BYTES]);

/* Deterministic RFC 8032 PureEdDSA sign: writes 64-byte signature `R || S`. */
void ed25519_sign(
    uint8_t sig[ED25519_SIG_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t sk_seed[ED25519_SK_SEED_BYTES],
    const uint8_t pk[ED25519_PK_BYTES]
);

/*
 * Strict RFC 8032 verification: rejects non-canonical S >= L, non-canonical
 * y >= 2^255 - 19, invalid curve points, x == 0 with sign bit == 1, and
 * small-order (torsion) points in A or R ([8]A == O or [8]R == O).
 * Returns 0 if VALID, -1 if INVALID.
 */
int ed25519_verify(
    const uint8_t sig[ED25519_SIG_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t pk[ED25519_PK_BYTES]
);

#endif /* POLARON_ED25519_H */
