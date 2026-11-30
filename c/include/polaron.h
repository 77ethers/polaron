/*
 * Polaron Post-Quantum Cryptography Library (libpolaron)
 * Version: 0.1.0-experimental
 * License: Dual MIT / Apache-2.0
 *
 * Misuse-resistant 3-function C99 ABI for Polaron-128f:
 *   - Secret Key:  32 bytes (compact seed)
 *   - Public Key:  88 bytes (32B crystal_seed || 56B directional conductivity)
 *   - Signature:   4,363 bytes (fixed-size VOLE-in-the-Head over F_{251^17})
 *
 * WARNING: v0.1 is experimental research-grade software. Pair with a classical
 * scheme (e.g. Ed25519 + Polaron-128f hybrid) until independent audits complete.
 */

#ifndef POLARON_H
#define POLARON_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define POLARON128F_SK_BYTES  32U
#define POLARON128F_PK_BYTES  88U
#define POLARON128F_SIG_BYTES 4363U

/*
 * Generate a Polaron-128f keypair from a caller-supplied 32-byte random seed
 * (deterministic; suitable for KATs, BIP-39 wallets, and OS CSPRNG wrappers).
 * Returns 0 on success, non-zero on error.
 */
int polaron128f_keygen_seed(
    uint8_t pk[POLARON128F_PK_BYTES],
    uint8_t sk_seed[POLARON128F_SK_BYTES],
    const uint8_t seed[POLARON128F_SK_BYTES]
);

/*
 * Sign `msg` of length `msg_len` using `sk_seed` and 32-byte `opt_rand`.
 *   - Pass opt_rand = all zeros for pure deterministic signing (KATs).
 *   - Pass opt_rand = 32 bytes from OS CSPRNG for hedged signing (recommended).
 * Writes fixed 4,363-byte signature into `sig`. Returns 0 on success.
 */
int polaron128f_sign_hedged(
    uint8_t sig[POLARON128F_SIG_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t sk_seed[POLARON128F_SK_BYTES],
    const uint8_t opt_rand[32]
);

/*
 * Verify a 4,363-byte Polaron-128f signature `sig` over `msg` against `pk`.
 * Returns 0 if VALID, -1 if INVALID.
 */
int polaron128f_verify(
    const uint8_t sig[POLARON128F_SIG_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t pk[POLARON128F_PK_BYTES]
);

/* Explicitly zeroize sensitive memory (cannot be optimized out by compiler). */
void polaron_zeroize(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* POLARON_H */
