/*
 * Polaron Hybrid Composite Signatures (Ed25519 + Polaron-128f / Polaron-128s)
 * Normative implementation of SPEC.md Section 5 in zero-dependency C99.
 *
 * Security properties:
 *   - Independent component sub-seeds derived via domain-separated SHAKE256.
 *   - Non-separable PK-bound domain-separated message pre-image M':
 *       msg_digest = SHA3-256("POLARON-HYBRID-MSG" || msg)
 *       M'         = DOMAIN_LABEL (30 B) || pk_hybrid || msg_digest (32 B)
 *     Signed by BOTH RFC 8032 Ed25519 and Polaron-128{f,s}.
 *   - Zero heap allocation (fixed stack M' buffer for any message length).
 *   - Strict AND-verification: returns 0 iff BOTH strict Ed25519 and Polaron pass.
 *   - Explicit volatile zeroization of all derived seeds and sensitive buffers.
 */

#include "polaron.h"
#include "ed25519.h"
#include "keccak.h"
#include <string.h>

#define HYBRID_MSG_DOM_LEN 18U
#define HYBRID_SK_DOM_LEN  36U
#define HYBRID_DOM_LEN     30U

static const char HYBRID_MSG_DOM[HYBRID_MSG_DOM_LEN + 1U] = "POLARON-HYBRID-MSG";

static const char HYBRID_128F_SK_ED[HYBRID_SK_DOM_LEN + 1U] = "POLARON-HYBRID-ED25519-128F-V1-SK-ED";
static const char HYBRID_128F_SK_PQ[HYBRID_SK_DOM_LEN + 1U] = "POLARON-HYBRID-ED25519-128F-V1-SK-PQ";
static const char HYBRID_128F_DOM[HYBRID_DOM_LEN + 1U]      = "POLARON-HYBRID-ED25519-128F-V1";

static const char HYBRID_128S_SK_ED[HYBRID_SK_DOM_LEN + 1U] = "POLARON-HYBRID-ED25519-128S-V1-SK-ED";
static const char HYBRID_128S_SK_PQ[HYBRID_SK_DOM_LEN + 1U] = "POLARON-HYBRID-ED25519-128S-V1-SK-PQ";
static const char HYBRID_128S_DOM[HYBRID_DOM_LEN + 1U]      = "POLARON-HYBRID-ED25519-128S-V1";

static void derive_subseed(
    uint8_t out[32],
    const char domain[HYBRID_SK_DOM_LEN + 1U],
    const uint8_t master_seed[32]
) {
    keccak_ctx ctx;
    shake256_init(&ctx);
    shake256_absorb(&ctx, (const uint8_t *)domain, HYBRID_SK_DOM_LEN);
    shake256_absorb(&ctx, master_seed, 32);
    shake256_finalize(&ctx);
    shake256_squeeze(out, 32, &ctx);
    polaron_zeroize(&ctx, sizeof(ctx));
}

static void build_hybrid_mprime(
    uint8_t *m_prime,
    const char domain[HYBRID_DOM_LEN + 1U],
    const uint8_t *pk,
    size_t pk_len,
    const uint8_t *msg,
    size_t msg_len
) {
    uint8_t msg_digest[32];
    keccak_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_absorb(&ctx, (const uint8_t *)HYBRID_MSG_DOM, HYBRID_MSG_DOM_LEN);
    if (msg_len > 0) {
        sha3_256_absorb(&ctx, msg, msg_len);
    }
    sha3_256_final(msg_digest, &ctx);

    memcpy(m_prime, domain, HYBRID_DOM_LEN);
    memcpy(m_prime + HYBRID_DOM_LEN, pk, pk_len);
    memcpy(m_prime + HYBRID_DOM_LEN + pk_len, msg_digest, 32);
    polaron_zeroize(msg_digest, sizeof(msg_digest));
    polaron_zeroize(&ctx, sizeof(ctx));
}

/* =========================================================================
 * Ed25519 + Polaron-128f Hybrid Composite
 * ========================================================================= */

int polaron_hybrid_128f_keygen_seed(
    uint8_t pk[POLARON_HYBRID_128F_PK_BYTES],
    uint8_t sk_seed[POLARON_HYBRID_128F_SK_BYTES],
    const uint8_t seed[POLARON_HYBRID_128F_SK_BYTES]
) {
    if (!pk || !sk_seed || !seed) return -1;

    uint8_t seed_copy[POLARON_HYBRID_128F_SK_BYTES];
    uint8_t ed_seed[32], pq_seed[32], pq_sk_tmp[POLARON128F_SK_BYTES];
    memcpy(seed_copy, seed, sizeof(seed_copy));
    derive_subseed(ed_seed, HYBRID_128F_SK_ED, seed_copy);
    derive_subseed(pq_seed, HYBRID_128F_SK_PQ, seed_copy);

    ed25519_keygen_seed(pk, ed_seed);
    int rc = polaron128f_keygen_seed(pk + ED25519_PK_BYTES, pq_sk_tmp, pq_seed);
    if (rc == 0) {
        memcpy(sk_seed, seed_copy, sizeof(seed_copy));
    }

    polaron_zeroize(seed_copy, sizeof(seed_copy));
    polaron_zeroize(ed_seed, sizeof(ed_seed));
    polaron_zeroize(pq_seed, sizeof(pq_seed));
    polaron_zeroize(pq_sk_tmp, sizeof(pq_sk_tmp));
    return rc;
}

int polaron_hybrid_128f_sign_hedged(
    uint8_t sig[POLARON_HYBRID_128F_SIG_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t sk_seed[POLARON_HYBRID_128F_SK_BYTES],
    const uint8_t opt_rand[32]
) {
    if (!sig || !sk_seed || !opt_rand || (msg_len > 0 && !msg)) return -1;

    uint8_t sk_copy[POLARON_HYBRID_128F_SK_BYTES], rand_copy[32];
    uint8_t ed_seed[32], pq_seed[32], pq_sk_tmp[POLARON128F_SK_BYTES];
    uint8_t pk[POLARON_HYBRID_128F_PK_BYTES];
    uint8_t m_prime[30 + POLARON_HYBRID_128F_PK_BYTES + 32];

    memcpy(sk_copy, sk_seed, sizeof(sk_copy));
    memcpy(rand_copy, opt_rand, sizeof(rand_copy));
    derive_subseed(ed_seed, HYBRID_128F_SK_ED, sk_copy);
    derive_subseed(pq_seed, HYBRID_128F_SK_PQ, sk_copy);

    ed25519_keygen_seed(pk, ed_seed);
    int rc = polaron128f_keygen_seed(pk + ED25519_PK_BYTES, pq_sk_tmp, pq_seed);
    if (rc == 0) {
        build_hybrid_mprime(m_prime, HYBRID_128F_DOM, pk, sizeof(pk), msg, msg_len);
        ed25519_sign(sig, m_prime, sizeof(m_prime), ed_seed, pk);
        rc = polaron128f_sign_hedged(
            sig + ED25519_SIG_BYTES, m_prime, sizeof(m_prime), pq_seed, rand_copy
        );
    }

    polaron_zeroize(sk_copy, sizeof(sk_copy));
    polaron_zeroize(rand_copy, sizeof(rand_copy));
    polaron_zeroize(ed_seed, sizeof(ed_seed));
    polaron_zeroize(pq_seed, sizeof(pq_seed));
    polaron_zeroize(pq_sk_tmp, sizeof(pq_sk_tmp));
    polaron_zeroize(m_prime, sizeof(m_prime));
    return rc;
}

int polaron_hybrid_128f_verify(
    const uint8_t sig[POLARON_HYBRID_128F_SIG_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t pk[POLARON_HYBRID_128F_PK_BYTES]
) {
    if (!sig || !pk || (msg_len > 0 && !msg)) return -1;

    uint8_t m_prime[30 + POLARON_HYBRID_128F_PK_BYTES + 32];
    build_hybrid_mprime(m_prime, HYBRID_128F_DOM, pk, POLARON_HYBRID_128F_PK_BYTES, msg, msg_len);

    if (ed25519_verify(sig, m_prime, sizeof(m_prime), pk) != 0) {
        return -1;
    }
    return polaron128f_verify(
        sig + ED25519_SIG_BYTES, m_prime, sizeof(m_prime), pk + ED25519_PK_BYTES
    );
}

/* =========================================================================
 * Ed25519 + Polaron-128s Hybrid Composite
 * ========================================================================= */

int polaron_hybrid_128s_keygen_seed(
    uint8_t pk[POLARON_HYBRID_128S_PK_BYTES],
    uint8_t sk_seed[POLARON_HYBRID_128S_SK_BYTES],
    const uint8_t seed[POLARON_HYBRID_128S_SK_BYTES]
) {
    if (!pk || !sk_seed || !seed) return -1;

    uint8_t seed_copy[POLARON_HYBRID_128S_SK_BYTES];
    uint8_t ed_seed[32], pq_seed[32], pq_sk_tmp[POLARON128S_SK_BYTES];
    memcpy(seed_copy, seed, sizeof(seed_copy));
    derive_subseed(ed_seed, HYBRID_128S_SK_ED, seed_copy);
    derive_subseed(pq_seed, HYBRID_128S_SK_PQ, seed_copy);

    ed25519_keygen_seed(pk, ed_seed);
    int rc = polaron128s_keygen_seed(pk + ED25519_PK_BYTES, pq_sk_tmp, pq_seed);
    if (rc == 0) {
        memcpy(sk_seed, seed_copy, sizeof(seed_copy));
    }

    polaron_zeroize(seed_copy, sizeof(seed_copy));
    polaron_zeroize(ed_seed, sizeof(ed_seed));
    polaron_zeroize(pq_seed, sizeof(pq_seed));
    polaron_zeroize(pq_sk_tmp, sizeof(pq_sk_tmp));
    return rc;
}

int polaron_hybrid_128s_sign_hedged(
    uint8_t sig[POLARON_HYBRID_128S_SIG_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t sk_seed[POLARON_HYBRID_128S_SK_BYTES],
    const uint8_t opt_rand[32]
) {
    if (!sig || !sk_seed || !opt_rand || (msg_len > 0 && !msg)) return -1;

    uint8_t sk_copy[POLARON_HYBRID_128S_SK_BYTES], rand_copy[32];
    uint8_t ed_seed[32], pq_seed[32], pq_sk_tmp[POLARON128S_SK_BYTES];
    uint8_t pk[POLARON_HYBRID_128S_PK_BYTES];
    uint8_t m_prime[30 + POLARON_HYBRID_128S_PK_BYTES + 32];

    memcpy(sk_copy, sk_seed, sizeof(sk_copy));
    memcpy(rand_copy, opt_rand, sizeof(rand_copy));
    derive_subseed(ed_seed, HYBRID_128S_SK_ED, sk_copy);
    derive_subseed(pq_seed, HYBRID_128S_SK_PQ, sk_copy);

    ed25519_keygen_seed(pk, ed_seed);
    int rc = polaron128s_keygen_seed(pk + ED25519_PK_BYTES, pq_sk_tmp, pq_seed);
    if (rc == 0) {
        build_hybrid_mprime(m_prime, HYBRID_128S_DOM, pk, sizeof(pk), msg, msg_len);
        ed25519_sign(sig, m_prime, sizeof(m_prime), ed_seed, pk);
        rc = polaron128s_sign_hedged(
            sig + ED25519_SIG_BYTES, m_prime, sizeof(m_prime), pq_seed, rand_copy
        );
    }

    polaron_zeroize(sk_copy, sizeof(sk_copy));
    polaron_zeroize(rand_copy, sizeof(rand_copy));
    polaron_zeroize(ed_seed, sizeof(ed_seed));
    polaron_zeroize(pq_seed, sizeof(pq_seed));
    polaron_zeroize(pq_sk_tmp, sizeof(pq_sk_tmp));
    polaron_zeroize(m_prime, sizeof(m_prime));
    return rc;
}

int polaron_hybrid_128s_verify(
    const uint8_t sig[POLARON_HYBRID_128S_SIG_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t pk[POLARON_HYBRID_128S_PK_BYTES]
) {
    if (!sig || !pk || (msg_len > 0 && !msg)) return -1;

    uint8_t m_prime[30 + POLARON_HYBRID_128S_PK_BYTES + 32];
    build_hybrid_mprime(m_prime, HYBRID_128S_DOM, pk, POLARON_HYBRID_128S_PK_BYTES, msg, msg_len);

    if (ed25519_verify(sig, m_prime, sizeof(m_prime), pk) != 0) {
        return -1;
    }
    return polaron128s_verify(
        sig + ED25519_SIG_BYTES, m_prime, sizeof(m_prime), pk + ED25519_PK_BYTES
    );
}
