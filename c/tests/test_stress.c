/*
 * libpolaron C99 Adversarial Stress, Edge-Case & Hardening Test Suite
 *
 * Strict ISO C99 (-std=c99 -Wall -Wextra -Werror -Wpedantic).
 * Uses a deterministic xorshift64* PRNG with a fixed seed for 100% reproducible
 * ASan/UBSan/CI verification across all 4 signature profiles and primitives:
 *   Suite 1: NULL pointer matrix (all 13 public APIs + ed25519_verify) & polaron_zeroize
 *   Suite 2: Overlapping / aliased input & output buffers across all 4 profiles
 *   Suite 3: Message-length boundary sweep (0..65536, plus 1 MiB for 128s/hybrid_128s)
 *   Suite 4: Polaron-128f & Hybrid-128f exhaustive non-canonical F_251 (251..255) matrix
 *   Suite 5: Exact-size malloc + full structural 1-bit tamper sweep + post-h_com A1_tilde
 *   Suite 6: Ed25519 strict canonical & ALL 8 small-order torsion points (standalone + hybrid)
 *   Suite 7: Internal primitive adversarial tests (compact_lt251, gf2_136, aes128_ctr, sha512)
 *   Suite 8: Deterministic randomized round-trip stress loop (SIMD vs Portable parity)
 */

#include "polaron.h"
#include "ed25519.h"
#include "polaron_arith.h"
#include "gf2_136.h"
#include "aes128.h"
#include "sha512.h"
#include "keccak.h"
#include "keccak_x4.h"
#include "cpu_features.h"

#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Deterministic xorshift64* PRNG
 * ========================================================================= */

#define STRESS_PRNG_SEED 0x243F6A8885A308D3ULL

static uint64_t g_rng_state = STRESS_PRNG_SEED;

static uint64_t rng_u64(void) {
    uint64_t x = g_rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static void rng_bytes(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)(rng_u64() >> 56);
    }
}

/* =========================================================================
 * Exact Wire Layout Constants (verified against polaron128f.c & polaron128s.c)
 * ========================================================================= */

/* Polaron-128f PK (88 B): [0..31] crystal_seed | [32..87] v_pub (56 B) */
#define F128_PK_VPUB_OFF     32U
#define F128_PK_VPUB_LEN     56U

/* Polaron-128f Sig (4,363 B):
 *   [0..31]     sig_salt (32 B)
 *   [32..63]    h_com (32 B)
 *   [64..95]    h_eval (32 B)
 *   [96..151]   delta_0 (56 B, F_251)
 *   [152..1607] deltas_align (16 * 91 = 1456 B, F_251)
 *   [1608..1625] u_tilde (18 B, F_251)
 *   [1626..1642] A1_tilde (17 B, F_251)
 *   [1643..4362] 17 trees * (128 B copath + 32 B hidden_lc = 160 B) = 2720 B
 */
#define F128_SIG_SALT_OFF    0U
#define F128_SIG_HCOM_OFF    32U
#define F128_SIG_HEVAL_OFF   64U
#define F128_SIG_DELTA0_OFF  96U
#define F128_SIG_DELTA0_LEN  56U
#define F128_SIG_DALIGN_OFF  152U
#define F128_SIG_DALIGN_LEN  1456U
#define F128_SIG_UTILDE_OFF  1608U
#define F128_SIG_UTILDE_LEN  18U
#define F128_SIG_A1_OFF      1626U
#define F128_SIG_A1_LEN      17U
#define F128_SIG_TREES_OFF   1643U
#define F128_TREE_STRIDE     160U

/* Polaron-128s PK (64 B): [0..31] crystal_seed | [32..63] v_pub (32 B) */
#define S128_PK_VPUB_OFF     32U
#define S128_PK_VPUB_LEN     32U

/* Polaron-128s Sig (3,955 B):
 *   [0..31]     sig_salt (32 B)
 *   [32..63]    h_com (32 B)
 *   [64..95]    h_eval (32 B)
 *   [96..127]   delta_0 (32 B)
 *   [128..1199] deltas_align (16 * 67 = 1072 B)
 *   [1200..1217] u_tilde (18 B)
 *   [1218..1234] A1_tilde (17 B)
 *   [1235..3954] 17 trees * (128 B copath + 32 B hidden_lc = 160 B) = 2720 B
 */
#define S128_SIG_SALT_OFF    0U
#define S128_SIG_HCOM_OFF    32U
#define S128_SIG_HEVAL_OFF   64U
#define S128_SIG_DELTA0_OFF  96U
#define S128_SIG_DALIGN_OFF  128U
#define S128_SIG_DALIGN_LEN  1072U
#define S128_SIG_UTILDE_OFF  1200U
#define S128_SIG_A1_OFF      1218U
#define S128_SIG_TREES_OFF   1235U
#define S128_TREE_STRIDE     160U

/* =========================================================================
 * Profile Dispatch Helpers
 * ========================================================================= */

enum profile_id {
    PROF_128F = 0,
    PROF_128S = 1,
    PROF_HYBRID_128F = 2,
    PROF_HYBRID_128S = 3,
    PROF_COUNT = 4
};

static const char *profile_name(int p) {
    switch (p) {
        case PROF_128F:        return "Polaron-128f";
        case PROF_128S:        return "Polaron-128s";
        case PROF_HYBRID_128F: return "Hybrid-128f";
        case PROF_HYBRID_128S: return "Hybrid-128s";
        default:               return "Unknown";
    }
}

static size_t profile_pk_bytes(int p) {
    switch (p) {
        case PROF_128F:        return POLARON128F_PK_BYTES;
        case PROF_128S:        return POLARON128S_PK_BYTES;
        case PROF_HYBRID_128F: return POLARON_HYBRID_128F_PK_BYTES;
        case PROF_HYBRID_128S: return POLARON_HYBRID_128S_PK_BYTES;
        default:               return 0U;
    }
}

static size_t profile_sig_bytes(int p) {
    switch (p) {
        case PROF_128F:        return POLARON128F_SIG_BYTES;
        case PROF_128S:        return POLARON128S_SIG_BYTES;
        case PROF_HYBRID_128F: return POLARON_HYBRID_128F_SIG_BYTES;
        case PROF_HYBRID_128S: return POLARON_HYBRID_128S_SIG_BYTES;
        default:               return 0U;
    }
}

static int prof_keygen(int p, uint8_t *pk, uint8_t *sk, const uint8_t *seed) {
    switch (p) {
        case PROF_128F:        return polaron128f_keygen_seed(pk, sk, seed);
        case PROF_128S:        return polaron128s_keygen_seed(pk, sk, seed);
        case PROF_HYBRID_128F: return polaron_hybrid_128f_keygen_seed(pk, sk, seed);
        case PROF_HYBRID_128S: return polaron_hybrid_128s_keygen_seed(pk, sk, seed);
        default:               return -1;
    }
}

static int prof_sign(int p, uint8_t *sig, const uint8_t *msg, size_t msg_len,
                     const uint8_t *sk, const uint8_t *opt_rand) {
    switch (p) {
        case PROF_128F:        return polaron128f_sign_hedged(sig, msg, msg_len, sk, opt_rand);
        case PROF_128S:        return polaron128s_sign_hedged(sig, msg, msg_len, sk, opt_rand);
        case PROF_HYBRID_128F: return polaron_hybrid_128f_sign_hedged(sig, msg, msg_len, sk, opt_rand);
        case PROF_HYBRID_128S: return polaron_hybrid_128s_sign_hedged(sig, msg, msg_len, sk, opt_rand);
        default:               return -1;
    }
}

static int prof_verify(int p, const uint8_t *sig, const uint8_t *msg, size_t msg_len,
                       const uint8_t *pk) {
    switch (p) {
        case PROF_128F:        return polaron128f_verify(sig, msg, msg_len, pk);
        case PROF_128S:        return polaron128s_verify(sig, msg, msg_len, pk);
        case PROF_HYBRID_128F: return polaron_hybrid_128f_verify(sig, msg, msg_len, pk);
        case PROF_HYBRID_128S: return polaron_hybrid_128s_verify(sig, msg, msg_len, pk);
        default:               return -1;
    }
}

/* Flip a single bit while keeping an F_251 byte strictly canonical (< 251). */
static uint8_t flip_1bit_canonical_f251(uint8_t v) {
    if ((v ^ 0x01U) < 251U) {
        return (uint8_t)(v ^ 0x01U);
    }
    return (uint8_t)(v ^ 0x02U);
}

/* Hybrid helper: derive Ed25519 or PQ sub-seed identically to polaron_hybrid.c */
static void derive_hybrid_subseed_test(uint8_t out[32], const char *domain, const uint8_t master[32]) {
    keccak_ctx ctx;
    shake256_init(&ctx);
    shake256_absorb(&ctx, (const uint8_t *)domain, strlen(domain));
    shake256_absorb(&ctx, master, 32U);
    shake256_finalize(&ctx);
    shake256_squeeze(out, 32U, &ctx);
}

/* Hybrid helper: build M' identically to polaron_hybrid.c */
static void build_hybrid_mprime_test(
    uint8_t *m_prime,
    const char *domain,
    const uint8_t *pk,
    size_t pk_len,
    const uint8_t *msg,
    size_t msg_len
) {
    uint8_t digest[32];
    keccak_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_absorb(&ctx, (const uint8_t *)"POLARON-HYBRID-MSG", 18U);
    if (msg_len > 0U) {
        sha3_256_absorb(&ctx, msg, msg_len);
    }
    sha3_256_final(digest, &ctx);

    memcpy(m_prime, domain, 30U);
    memcpy(m_prime + 30U, pk, pk_len);
    memcpy(m_prime + 30U + pk_len, digest, 32U);
}

/* =========================================================================
 * Suite 1: NULL pointer matrix (all 13 public APIs + ed25519_verify)
 *          & polaron_zeroize edge / alignment / canary tests
 * ========================================================================= */

static int test_suite1_null_and_zeroize(void) {
    uint8_t seed[32], opt_rand[32], msg_nonempty[8];
    uint8_t valid_empty_buf[1] = { 0x5AU };
    uint8_t pk[POLARON_HYBRID_128F_PK_BYTES];
    uint8_t sk[32];
    uint8_t sig_null[POLARON_HYBRID_128F_SIG_BYTES];
    uint8_t sig_empty[POLARON_HYBRID_128F_SIG_BYTES];

    rng_bytes(seed, sizeof(seed));
    rng_bytes(opt_rand, sizeof(opt_rand));
    rng_bytes(msg_nonempty, sizeof(msg_nonempty));

    for (int p = 0; p < PROF_COUNT; p++) {
        size_t sig_len = profile_sig_bytes(p);

        /* keygen_seed NULL matrix */
        if (prof_keygen(p, NULL, sk, seed) != -1 ||
            prof_keygen(p, pk, NULL, seed) != -1 ||
            prof_keygen(p, pk, sk, NULL) != -1 ||
            prof_keygen(p, NULL, NULL, NULL) != -1) {
            fprintf(stderr, "FAIL [Suite 1]: %s keygen_seed accepted NULL arg\n", profile_name(p));
            return -1;
        }
        if (prof_keygen(p, pk, sk, seed) != 0) {
            fprintf(stderr, "FAIL [Suite 1]: %s valid keygen_seed failed\n", profile_name(p));
            return -1;
        }

        /* sign_hedged NULL matrix */
        if (prof_sign(p, NULL, msg_nonempty, sizeof(msg_nonempty), sk, opt_rand) != -1 ||
            prof_sign(p, sig_empty, msg_nonempty, sizeof(msg_nonempty), NULL, opt_rand) != -1 ||
            prof_sign(p, sig_empty, msg_nonempty, sizeof(msg_nonempty), sk, NULL) != -1 ||
            prof_sign(p, sig_empty, NULL, 1U, sk, opt_rand) != -1 ||
            prof_sign(p, sig_empty, NULL, (size_t)-1, sk, opt_rand) != -1 ||
            prof_sign(p, NULL, NULL, 0U, NULL, NULL) != -1) {
            fprintf(stderr, "FAIL [Suite 1]: %s sign_hedged accepted invalid NULL arg\n", profile_name(p));
            return -1;
        }

        /* msg == NULL && msg_len == 0 MUST succeed and be BIT-IDENTICAL to valid empty buf */
        memset(sig_null, 0xCC, sig_len);
        memset(sig_empty, 0x33, sig_len);
        if (prof_sign(p, sig_null, NULL, 0U, sk, opt_rand) != 0) {
            fprintf(stderr, "FAIL [Suite 1]: %s sign_hedged(NULL, 0) failed\n", profile_name(p));
            return -1;
        }
        if (prof_sign(p, sig_empty, valid_empty_buf, 0U, sk, opt_rand) != 0) {
            fprintf(stderr, "FAIL [Suite 1]: %s sign_hedged(empty_buf, 0) failed\n", profile_name(p));
            return -1;
        }
        if (memcmp(sig_null, sig_empty, sig_len) != 0) {
            fprintf(stderr, "FAIL [Suite 1]: %s sign(NULL,0) != sign(empty_buf,0)\n", profile_name(p));
            return -1;
        }

        /* verify NULL matrix */
        if (prof_verify(p, NULL, msg_nonempty, sizeof(msg_nonempty), pk) != -1 ||
            prof_verify(p, sig_null, msg_nonempty, sizeof(msg_nonempty), NULL) != -1 ||
            prof_verify(p, sig_null, NULL, 1U, pk) != -1 ||
            prof_verify(p, sig_null, NULL, (size_t)-1, pk) != -1 ||
            prof_verify(p, NULL, NULL, 0U, NULL) != -1) {
            fprintf(stderr, "FAIL [Suite 1]: %s verify accepted invalid NULL arg\n", profile_name(p));
            return -1;
        }

        /* Verify empty signature with both (NULL, 0) and (valid_empty_buf, 0) */
        if (prof_verify(p, sig_null, NULL, 0U, pk) != 0 ||
            prof_verify(p, sig_null, valid_empty_buf, 0U, pk) != 0) {
            fprintf(stderr, "FAIL [Suite 1]: %s verify(empty) rejected valid sig\n", profile_name(p));
            return -1;
        }
    }

    /* Direct ed25519_verify NULL checks */
    uint8_t ed_pk[ED25519_PK_BYTES], ed_sig[ED25519_SIG_BYTES];
    ed25519_keygen_seed(ed_pk, seed);
    ed25519_sign(ed_sig, NULL, 0U, seed, ed_pk);
    if (ed25519_verify(ed_sig, NULL, 0U, ed_pk) != 0 ||
        ed25519_verify(ed_sig, valid_empty_buf, 0U, ed_pk) != 0) {
        fprintf(stderr, "FAIL [Suite 1]: ed25519_verify rejected valid empty sig\n");
        return -1;
    }
    if (ed25519_verify(NULL, msg_nonempty, sizeof(msg_nonempty), ed_pk) != -1 ||
        ed25519_verify(ed_sig, msg_nonempty, sizeof(msg_nonempty), NULL) != -1 ||
        ed25519_verify(NULL, NULL, 0U, NULL) != -1 ||
        ed25519_verify(ed_sig, NULL, 1U, ed_pk) != -1 ||
        ed25519_verify(ed_sig, NULL, (size_t)-1, ed_pk) != -1) {
        fprintf(stderr, "FAIL [Suite 1]: ed25519_verify accepted NULL arg\n");
        return -1;
    }

    /* polaron_zeroize(NULL, ...) safety + unaligned canary sweep */
    polaron_zeroize(NULL, 0U);
    polaron_zeroize(NULL, 16U);

    static const size_t align_offs[5] = { 0U, 1U, 3U, 5U, 7U };
    for (size_t ai = 0; ai < sizeof(align_offs) / sizeof(align_offs[0]); ai++) {
        size_t off = align_offs[ai];
        for (size_t len = 0U; len <= 33U; len++) {
            uint8_t buf[64];
            memset(buf, 0xA5, sizeof(buf));
            size_t start = 8U + off;
            polaron_zeroize(buf + start, len);

            for (size_t i = 0; i < start; i++) {
                if (buf[i] != 0xA5U) {
                    fprintf(stderr, "FAIL [Suite 1]: polaron_zeroize underflow at off=%zu len=%zu\n", off, len);
                    return -1;
                }
            }
            for (size_t i = start; i < start + len; i++) {
                if (buf[i] != 0x00U) {
                    fprintf(stderr, "FAIL [Suite 1]: polaron_zeroize left non-zero at off=%zu len=%zu idx=%zu\n",
                            off, len, i - start);
                    return -1;
                }
            }
            for (size_t i = start + len; i < sizeof(buf); i++) {
                if (buf[i] != 0xA5U) {
                    fprintf(stderr, "FAIL [Suite 1]: polaron_zeroize overflow at off=%zu len=%zu\n", off, len);
                    return -1;
                }
            }
        }
    }

    printf("  [PASS] Suite 1: NULL pointer matrix (13 public APIs + ed25519_verify) & polaron_zeroize\n");
    return 0;
}

/* =========================================================================
 * Suite 2: Overlapping / aliased buffers across all 4 profiles
 * ========================================================================= */

static int test_suite2_overlapping_buffers(void) {
    uint8_t seed[32], opt_rand[32], msg[64];
    rng_bytes(seed, sizeof(seed));
    rng_bytes(opt_rand, sizeof(opt_rand));
    rng_bytes(msg, sizeof(msg));

    for (int p = 0; p < PROF_COUNT; p++) {
        size_t pk_len = profile_pk_bytes(p);
        size_t sig_len = profile_sig_bytes(p);

        uint8_t pk_ref[POLARON_HYBRID_128F_PK_BYTES];
        uint8_t sk_ref[32];
        uint8_t sig_ref[POLARON_HYBRID_128F_SIG_BYTES];

        if (prof_keygen(p, pk_ref, sk_ref, seed) != 0 ||
            prof_sign(p, sig_ref, msg, sizeof(msg), sk_ref, opt_rand) != 0 ||
            prof_verify(p, sig_ref, msg, sizeof(msg), pk_ref) != 0) {
            fprintf(stderr, "FAIL [Suite 2]: %s reference setup failed\n", profile_name(p));
            return -1;
        }

        /* 1. keygen_seed(pk, buf, buf): sk_seed == seed */
        uint8_t pk_got[POLARON_HYBRID_128F_PK_BYTES];
        uint8_t sk_buf[64];
        memcpy(sk_buf, seed, 32U);
        if (prof_keygen(p, pk_got, sk_buf, sk_buf) != 0 ||
            memcmp(pk_got, pk_ref, pk_len) != 0 ||
            memcmp(sk_buf, sk_ref, 32U) != 0) {
            fprintf(stderr, "FAIL [Suite 2]: %s keygen_seed(sk==seed) mismatch\n", profile_name(p));
            return -1;
        }

        /* 2. keygen_seed partial overlap: sk_seed = seed + 16 and seed = sk_seed + 16 */
        memset(sk_buf, 0xCC, sizeof(sk_buf));
        memcpy(sk_buf, seed, 32U);
        if (prof_keygen(p, pk_got, sk_buf + 16U, sk_buf) != 0 ||
            memcmp(pk_got, pk_ref, pk_len) != 0 ||
            memcmp(sk_buf + 16U, sk_ref, 32U) != 0) {
            fprintf(stderr, "FAIL [Suite 2]: %s keygen_seed(sk=seed+16) mismatch\n", profile_name(p));
            return -1;
        }

        memset(sk_buf, 0xCC, sizeof(sk_buf));
        memcpy(sk_buf + 16U, seed, 32U);
        if (prof_keygen(p, pk_got, sk_buf, sk_buf + 16U) != 0 ||
            memcmp(pk_got, pk_ref, pk_len) != 0 ||
            memcmp(sk_buf, sk_ref, 32U) != 0) {
            fprintf(stderr, "FAIL [Suite 2]: %s keygen_seed(seed=sk+16) mismatch\n", profile_name(p));
            return -1;
        }

        /* 3. keygen_seed with pk overlapping seed (exact and +16) */
        uint8_t pk_alias[POLARON_HYBRID_128F_PK_BYTES + 32U];
        uint8_t sk_got[32];
        memset(pk_alias, 0xAA, sizeof(pk_alias));
        memcpy(pk_alias, seed, 32U);
        if (prof_keygen(p, pk_alias, sk_got, pk_alias) != 0 ||
            memcmp(pk_alias, pk_ref, pk_len) != 0 ||
            memcmp(sk_got, sk_ref, 32U) != 0) {
            fprintf(stderr, "FAIL [Suite 2]: %s keygen_seed(pk==seed) mismatch\n", profile_name(p));
            return -1;
        }

        memset(pk_alias, 0xAA, sizeof(pk_alias));
        memcpy(pk_alias + 16U, seed, 32U);
        if (prof_keygen(p, pk_alias, sk_got, pk_alias + 16U) != 0 ||
            memcmp(pk_alias, pk_ref, pk_len) != 0 ||
            memcmp(sk_got, sk_ref, 32U) != 0) {
            fprintf(stderr, "FAIL [Suite 2]: %s keygen_seed(pk overlaps seed+16) mismatch\n", profile_name(p));
            return -1;
        }

        /* 4. sign_hedged with sig overlapping msg, sk_seed, and opt_rand */
        uint8_t sig_alias[POLARON_HYBRID_128F_SIG_BYTES + 128U];

        /* 4a. sig == msg */
        memset(sig_alias, 0x55, sizeof(sig_alias));
        memcpy(sig_alias, msg, sizeof(msg));
        if (prof_sign(p, sig_alias, sig_alias, sizeof(msg), sk_ref, opt_rand) != 0 ||
            memcmp(sig_alias, sig_ref, sig_len) != 0) {
            fprintf(stderr, "FAIL [Suite 2]: %s sign_hedged(sig==msg) mismatch\n", profile_name(p));
            return -1;
        }

        /* 4b. sig partially overlaps msg (msg at sig + 64) */
        memset(sig_alias, 0x55, sizeof(sig_alias));
        memcpy(sig_alias + 64U, msg, sizeof(msg));
        if (prof_sign(p, sig_alias, sig_alias + 64U, sizeof(msg), sk_ref, opt_rand) != 0 ||
            memcmp(sig_alias, sig_ref, sig_len) != 0) {
            fprintf(stderr, "FAIL [Suite 2]: %s sign_hedged(sig overlaps msg+64) mismatch\n", profile_name(p));
            return -1;
        }

        /* 4c. sig == sk_seed and sig overlaps sk_seed+16 */
        memset(sig_alias, 0x55, sizeof(sig_alias));
        memcpy(sig_alias, sk_ref, 32U);
        if (prof_sign(p, sig_alias, msg, sizeof(msg), sig_alias, opt_rand) != 0 ||
            memcmp(sig_alias, sig_ref, sig_len) != 0) {
            fprintf(stderr, "FAIL [Suite 2]: %s sign_hedged(sig==sk_seed) mismatch\n", profile_name(p));
            return -1;
        }
        memset(sig_alias, 0x55, sizeof(sig_alias));
        memcpy(sig_alias + 16U, sk_ref, 32U);
        if (prof_sign(p, sig_alias, msg, sizeof(msg), sig_alias + 16U, opt_rand) != 0 ||
            memcmp(sig_alias, sig_ref, sig_len) != 0) {
            fprintf(stderr, "FAIL [Suite 2]: %s sign_hedged(sig overlaps sk_seed+16) mismatch\n", profile_name(p));
            return -1;
        }

        /* 4d. sig == opt_rand and sig overlaps opt_rand+48 */
        memset(sig_alias, 0x55, sizeof(sig_alias));
        memcpy(sig_alias, opt_rand, 32U);
        if (prof_sign(p, sig_alias, msg, sizeof(msg), sk_ref, sig_alias) != 0 ||
            memcmp(sig_alias, sig_ref, sig_len) != 0) {
            fprintf(stderr, "FAIL [Suite 2]: %s sign_hedged(sig==opt_rand) mismatch\n", profile_name(p));
            return -1;
        }
        memset(sig_alias, 0x55, sizeof(sig_alias));
        memcpy(sig_alias + 48U, opt_rand, 32U);
        if (prof_sign(p, sig_alias, msg, sizeof(msg), sk_ref, sig_alias + 48U) != 0 ||
            memcmp(sig_alias, sig_ref, sig_len) != 0) {
            fprintf(stderr, "FAIL [Suite 2]: %s sign_hedged(sig overlaps opt_rand+48) mismatch\n", profile_name(p));
            return -1;
        }

        /* 4e. sk_seed == opt_rand */
        uint8_t sig_same_ref[POLARON_HYBRID_128F_SIG_BYTES];
        uint8_t sk_copy[32];
        memcpy(sk_copy, sk_ref, 32U);
        if (prof_sign(p, sig_same_ref, msg, sizeof(msg), sk_ref, sk_copy) != 0 ||
            prof_sign(p, sig_alias, msg, sizeof(msg), sk_ref, sk_ref) != 0 ||
            memcmp(sig_alias, sig_same_ref, sig_len) != 0) {
            fprintf(stderr, "FAIL [Suite 2]: %s sign_hedged(sk_seed==opt_rand) mismatch\n", profile_name(p));
            return -1;
        }

        /* 5. verify aliasing: pk == msg (valid!), sig == msg (rejects cleanly), pk overlaps sig */
        uint8_t sig_over_pk[POLARON_HYBRID_128F_SIG_BYTES];
        if (prof_sign(p, sig_over_pk, pk_ref, pk_len, sk_ref, opt_rand) != 0 ||
            prof_verify(p, sig_over_pk, pk_ref, pk_len, pk_ref) != 0) {
            fprintf(stderr, "FAIL [Suite 2]: %s verify(pk==msg) rejected valid sig\n", profile_name(p));
            return -1;
        }
        if (prof_verify(p, sig_ref, sig_ref, sizeof(msg), pk_ref) != -1 ||
            prof_verify(p, sig_ref, sig_ref, sig_len, pk_ref) != -1) {
            fprintf(stderr, "FAIL [Suite 2]: %s verify(sig==msg) unexpectedly accepted\n", profile_name(p));
            return -1;
        }
        if (prof_verify(p, sig_ref, msg, sizeof(msg), sig_ref) != -1 ||
            prof_verify(p, sig_ref, msg, sizeof(msg), sig_ref + 16U) != -1) {
            fprintf(stderr, "FAIL [Suite 2]: %s verify(pk overlaps sig) unexpectedly accepted\n", profile_name(p));
            return -1;
        }
    }

    printf("  [PASS] Suite 2: Overlapping / aliased buffers (keygen, sign, verify across all 4 profiles)\n");
    return 0;
}

/* =========================================================================
 * Suite 3: Message-length boundary & large-message sweep (all 4 profiles)
 * ========================================================================= */

static int test_suite3_message_lengths(uint32_t hw) {
    static const size_t lens[] = {
        0U, 1U, 7U, 8U, 9U,
        47U, 48U, 49U,
        63U, 64U, 65U,
        111U, 112U, 113U,
        117U, 118U, 119U,
        127U, 128U, 129U,
        135U, 136U, 137U,
        255U, 256U,
        271U, 272U, 273U,
        4096U, 65536U
    };
    const size_t n_lens = sizeof(lens) / sizeof(lens[0]);

    /* Representative Keccak/SHA-512 rate boundary lengths checked for SIMD == Portable parity */
    static const size_t parity_lens[] = { 0U, 118U, 136U, 272U };
    const size_t n_parity = sizeof(parity_lens) / sizeof(parity_lens[0]);

    uint8_t seed[32], opt_rand[32];
    rng_bytes(seed, sizeof(seed));
    rng_bytes(opt_rand, sizeof(opt_rand));

    uint8_t pks[PROF_COUNT][POLARON_HYBRID_128F_PK_BYTES];
    uint8_t sks[PROF_COUNT][32];
    for (int p = 0; p < PROF_COUNT; p++) {
        seed[0] = (uint8_t)(0x40U + (uint8_t)p);
        if (prof_keygen(p, pks[p], sks[p], seed) != 0) {
            fprintf(stderr, "FAIL [Suite 3]: keygen failed for %s\n", profile_name(p));
            return -1;
        }
    }

    uint8_t sig_simd[POLARON_HYBRID_128F_SIG_BYTES];
    uint8_t sig_port[POLARON_HYBRID_128F_SIG_BYTES];
    uint8_t empty_sentinel[1] = { 0 };

    for (size_t li = 0; li < n_lens; li++) {
        size_t len = lens[li];
        uint8_t *msg = (len > 0U) ? (uint8_t *)malloc(len) : empty_sentinel;
        if (!msg) {
            fprintf(stderr, "FAIL [Suite 3]: malloc(%zu) failed\n", len);
            return -1;
        }
        if (len > 0U) {
            rng_bytes(msg, len);
        }

        int check_parity = 0;
        if (hw != 0U) {
            for (size_t pi = 0; pi < n_parity; pi++) {
                if (len == parity_lens[pi]) {
                    check_parity = 1;
                    break;
                }
            }
        }

        for (int p = 0; p < PROF_COUNT; p++) {
            size_t sig_len = profile_sig_bytes(p);
            if (prof_sign(p, sig_simd, msg, len, sks[p], opt_rand) != 0 ||
                prof_verify(p, sig_simd, msg, len, pks[p]) != 0) {
                fprintf(stderr, "FAIL [Suite 3]: %s sign/verify failed at len=%zu\n", profile_name(p), len);
                if (len > 0U) free(msg);
                return -1;
            }
            if (check_parity) {
                polaron_cpu_set_override(0U, 1);
                int rc_s = prof_sign(p, sig_port, msg, len, sks[p], opt_rand);
                int rc_v = prof_verify(p, sig_simd, msg, len, pks[p]);
                polaron_cpu_set_override(0U, 0);
                if (rc_s != 0 || rc_v != 0 || memcmp(sig_simd, sig_port, sig_len) != 0) {
                    fprintf(stderr, "FAIL [Suite 3]: %s SIMD != Portable at len=%zu\n", profile_name(p), len);
                    if (len > 0U) free(msg);
                    return -1;
                }
            }
        }

        if (len > 0U) free(msg);
    }

    /* 1 MiB (1,048,576 B) large-message sweep for Polaron-128s & Hybrid-128s */
    const size_t one_mib = 1048576U;
    uint8_t *big_msg = (uint8_t *)malloc(one_mib);
    if (!big_msg) {
        fprintf(stderr, "FAIL [Suite 3]: malloc(1 MiB) failed\n");
        return -1;
    }
    for (size_t i = 0; i < one_mib; i++) {
        big_msg[i] = (uint8_t)((i * 131U + 17U) & 0xFFU);
    }
    static const int big_profs[2] = { PROF_128S, PROF_HYBRID_128S };
    for (size_t bi = 0; bi < 2U; bi++) {
        int p = big_profs[bi];
        if (prof_sign(p, sig_simd, big_msg, one_mib, sks[p], opt_rand) != 0 ||
            prof_verify(p, sig_simd, big_msg, one_mib, pks[p]) != 0) {
            fprintf(stderr, "FAIL [Suite 3]: %s failed on 1 MiB message\n", profile_name(p));
            free(big_msg);
            return -1;
        }
        /* Flip last byte of 1 MiB message -> must reject */
        big_msg[one_mib - 1U] ^= 0x80U;
        if (prof_verify(p, sig_simd, big_msg, one_mib, pks[p]) != -1) {
            fprintf(stderr, "FAIL [Suite 3]: %s accepted 1 MiB message with flipped tail byte\n", profile_name(p));
            free(big_msg);
            return -1;
        }
        big_msg[one_mib - 1U] ^= 0x80U;
    }
    free(big_msg);

    printf("  [PASS] Suite 3: Message-length boundaries (30 sizes x 4 profiles + 1 MiB 128s/Hybrid-128s + SIMD parity)\n");
    return 0;
}

/* =========================================================================
 * Suite 4: Polaron-128f & Hybrid-128f exhaustive non-canonical F_251 matrix
 * ========================================================================= */

static int test_suite4_noncanonical_f251_matrix(void) {
    uint8_t seed[32], opt_rand[32];
    const uint8_t msg[] = "Polaron-128f canonical F_251 boundary matrix";
    const size_t msg_len = sizeof(msg) - 1U;
    rng_bytes(seed, sizeof(seed));
    rng_bytes(opt_rand, sizeof(opt_rand));

    uint8_t pk_f[POLARON128F_PK_BYTES], sk_f[POLARON128F_SK_BYTES], sig_f[POLARON128F_SIG_BYTES];
    uint8_t pk_h[POLARON_HYBRID_128F_PK_BYTES], sk_h[POLARON_HYBRID_128F_SK_BYTES], sig_h[POLARON_HYBRID_128F_SIG_BYTES];
    uint8_t ed_seed[32];

    if (polaron128f_keygen_seed(pk_f, sk_f, seed) != 0 ||
        polaron128f_sign_hedged(sig_f, msg, msg_len, sk_f, opt_rand) != 0 ||
        polaron128f_verify(sig_f, msg, msg_len, pk_f) != 0) {
        fprintf(stderr, "FAIL [Suite 4]: Polaron-128f base setup failed\n");
        return -1;
    }
    if (polaron_hybrid_128f_keygen_seed(pk_h, sk_h, seed) != 0 ||
        polaron_hybrid_128f_sign_hedged(sig_h, msg, msg_len, sk_h, opt_rand) != 0 ||
        polaron_hybrid_128f_verify(sig_h, msg, msg_len, pk_h) != 0) {
        fprintf(stderr, "FAIL [Suite 4]: Hybrid-128f base setup failed\n");
        return -1;
    }
    derive_hybrid_subseed_test(ed_seed, "POLARON-HYBRID-ED25519-128F-V1-SK-ED", seed);

    /* Region 1: v_pub in PK (first, middle, last) for values 251..255 */
    const size_t vpub_pos[3] = {
        F128_PK_VPUB_OFF,
        F128_PK_VPUB_OFF + (F128_PK_VPUB_LEN / 2U),
        F128_PK_VPUB_OFF + F128_PK_VPUB_LEN - 1U
    };
    for (size_t pi = 0; pi < 3U; pi++) {
        for (unsigned int val = 251U; val <= 255U; val++) {
            uint8_t bad_v = (uint8_t)val;
            /* Standalone 128f PK */
            uint8_t bad_pk_f[POLARON128F_PK_BYTES];
            memcpy(bad_pk_f, pk_f, sizeof(bad_pk_f));
            bad_pk_f[vpub_pos[pi]] = bad_v;
            if (polaron128f_verify(sig_f, msg, msg_len, bad_pk_f) != -1) {
                fprintf(stderr, "FAIL [Suite 4]: 128f accepted non-canonical v_pub[%zu]=%u\n",
                        vpub_pos[pi], val);
                return -1;
            }

            /* Hybrid 128f PK: (a) direct mutation and (b) Ed25519-resigned so polaron128f_verify executes */
            uint8_t bad_pk_h[POLARON_HYBRID_128F_PK_BYTES];
            uint8_t bad_sig_h[POLARON_HYBRID_128F_SIG_BYTES];
            memcpy(bad_pk_h, pk_h, sizeof(bad_pk_h));
            bad_pk_h[ED25519_PK_BYTES + vpub_pos[pi]] = bad_v;

            if (polaron_hybrid_128f_verify(sig_h, msg, msg_len, bad_pk_h) != -1) {
                fprintf(stderr, "FAIL [Suite 4]: Hybrid-128f accepted non-canonical PK v_pub=%u\n", val);
                return -1;
            }

            memcpy(bad_sig_h, sig_h, sizeof(bad_sig_h));
            uint8_t m_prime[30U + POLARON_HYBRID_128F_PK_BYTES + 32U];
            build_hybrid_mprime_test(
                m_prime, "POLARON-HYBRID-ED25519-128F-V1",
                bad_pk_h, sizeof(bad_pk_h), msg, msg_len
            );
            ed25519_sign(bad_sig_h, m_prime, sizeof(m_prime), ed_seed, bad_pk_h);
            if (ed25519_verify(bad_sig_h, m_prime, sizeof(m_prime), bad_pk_h) != 0) {
                fprintf(stderr, "FAIL [Suite 4]: Hybrid-128f Ed25519 re-sign sanity check failed\n");
                return -1;
            }
            if (polaron_hybrid_128f_verify(bad_sig_h, msg, msg_len, bad_pk_h) != -1) {
                fprintf(stderr, "FAIL [Suite 4]: Hybrid-128f accepted resigned non-canonical PK v_pub=%u\n",
                        val);
                return -1;
            }
        }
    }

    /* Regions 2..5 in Sig: delta_0, deltas_align, u_tilde, A1_tilde */
    static const struct {
        const char *name;
        size_t off;
        size_t len;
    } sig_regions[4] = {
        { "delta_0",      F128_SIG_DELTA0_OFF, F128_SIG_DELTA0_LEN },
        { "deltas_align", F128_SIG_DALIGN_OFF, F128_SIG_DALIGN_LEN },
        { "u_tilde",      F128_SIG_UTILDE_OFF, F128_SIG_UTILDE_LEN },
        { "A1_tilde",     F128_SIG_A1_OFF,     F128_SIG_A1_LEN }
    };

    for (size_t ri = 0; ri < 4U; ri++) {
        size_t pos[3];
        pos[0] = sig_regions[ri].off;
        pos[1] = sig_regions[ri].off + (sig_regions[ri].len / 2U);
        pos[2] = sig_regions[ri].off + sig_regions[ri].len - 1U;

        for (size_t pi = 0; pi < 3U; pi++) {
            for (unsigned int val = 251U; val <= 255U; val++) {
                uint8_t bad_v = (uint8_t)val;
                uint8_t bad_sig_f[POLARON128F_SIG_BYTES];
                memcpy(bad_sig_f, sig_f, sizeof(bad_sig_f));
                bad_sig_f[pos[pi]] = bad_v;
                if (polaron128f_verify(bad_sig_f, msg, msg_len, pk_f) != -1) {
                    fprintf(stderr, "FAIL [Suite 4]: 128f accepted non-canonical %s[%zu]=%u\n",
                            sig_regions[ri].name, pos[pi], val);
                    return -1;
                }

                /* Hybrid-128f: Ed25519 sig half stays 100% valid, forcing entry into polaron128f_verify! */
                uint8_t bad_sig_h[POLARON_HYBRID_128F_SIG_BYTES];
                memcpy(bad_sig_h, sig_h, sizeof(bad_sig_h));
                bad_sig_h[ED25519_SIG_BYTES + pos[pi]] = bad_v;
                if (polaron_hybrid_128f_verify(bad_sig_h, msg, msg_len, pk_h) != -1) {
                    fprintf(stderr, "FAIL [Suite 4]: Hybrid-128f accepted non-canonical %s[%zu]=%u\n",
                            sig_regions[ri].name, pos[pi], val);
                    return -1;
                }
            }
        }
    }

    printf("  [PASS] Suite 4: Polaron-128f & Hybrid-128f non-canonical F_251 (251..255) matrix (5 regions x 3 pos x 5 vals)\n");
    return 0;
}

/* =========================================================================
 * Suite 5: Exact-size malloc + full structural 1-bit tamper sweep
 *          + post-h_com A1_tilde tamper + cross-profile / stripping checks
 * ========================================================================= */

static int test_suite5_exact_malloc_and_structural_tamper(void) {
    const size_t msg_len = 53U;
    uint8_t *seed     = (uint8_t *)malloc(32U);
    uint8_t *opt_rand = (uint8_t *)malloc(32U);
    uint8_t *msg      = (uint8_t *)malloc(msg_len);
    if (!seed || !opt_rand || !msg) {
        free(seed); free(opt_rand); free(msg);
        return -1;
    }
    rng_bytes(seed, 32U);
    rng_bytes(opt_rand, 32U);
    rng_bytes(msg, msg_len);

    /* Exact-size heap allocations for all 4 profiles */
    uint8_t *pk_f  = (uint8_t *)malloc(POLARON128F_PK_BYTES);
    uint8_t *sk_f  = (uint8_t *)malloc(POLARON128F_SK_BYTES);
    uint8_t *sig_f = (uint8_t *)malloc(POLARON128F_SIG_BYTES);

    uint8_t *pk_s  = (uint8_t *)malloc(POLARON128S_PK_BYTES);
    uint8_t *sk_s  = (uint8_t *)malloc(POLARON128S_SK_BYTES);
    uint8_t *sig_s = (uint8_t *)malloc(POLARON128S_SIG_BYTES);

    uint8_t *pk_hf  = (uint8_t *)malloc(POLARON_HYBRID_128F_PK_BYTES);
    uint8_t *sk_hf  = (uint8_t *)malloc(POLARON_HYBRID_128F_SK_BYTES);
    uint8_t *sig_hf = (uint8_t *)malloc(POLARON_HYBRID_128F_SIG_BYTES);

    uint8_t *pk_hs  = (uint8_t *)malloc(POLARON_HYBRID_128S_PK_BYTES);
    uint8_t *sk_hs  = (uint8_t *)malloc(POLARON_HYBRID_128S_SK_BYTES);
    uint8_t *sig_hs = (uint8_t *)malloc(POLARON_HYBRID_128S_SIG_BYTES);

    int rc = -1;
    if (!pk_f || !sk_f || !sig_f || !pk_s || !sk_s || !sig_s ||
        !pk_hf || !sk_hf || !sig_hf || !pk_hs || !sk_hs || !sig_hs) {
        goto cleanup;
    }

    if (polaron128f_keygen_seed(pk_f, sk_f, seed) != 0 ||
        polaron128f_sign_hedged(sig_f, msg, msg_len, sk_f, opt_rand) != 0 ||
        polaron128f_verify(sig_f, msg, msg_len, pk_f) != 0) {
        fprintf(stderr, "FAIL [Suite 5]: exact-malloc 128f round-trip failed\n");
        goto cleanup;
    }
    if (polaron128s_keygen_seed(pk_s, sk_s, seed) != 0 ||
        polaron128s_sign_hedged(sig_s, msg, msg_len, sk_s, opt_rand) != 0 ||
        polaron128s_verify(sig_s, msg, msg_len, pk_s) != 0) {
        fprintf(stderr, "FAIL [Suite 5]: exact-malloc 128s round-trip failed\n");
        goto cleanup;
    }
    if (polaron_hybrid_128f_keygen_seed(pk_hf, sk_hf, seed) != 0 ||
        polaron_hybrid_128f_sign_hedged(sig_hf, msg, msg_len, sk_hf, opt_rand) != 0 ||
        polaron_hybrid_128f_verify(sig_hf, msg, msg_len, pk_hf) != 0) {
        fprintf(stderr, "FAIL [Suite 5]: exact-malloc hybrid_128f round-trip failed\n");
        goto cleanup;
    }
    if (polaron_hybrid_128s_keygen_seed(pk_hs, sk_hs, seed) != 0 ||
        polaron_hybrid_128s_sign_hedged(sig_hs, msg, msg_len, sk_hs, opt_rand) != 0 ||
        polaron_hybrid_128s_verify(sig_hs, msg, msg_len, pk_hs) != 0) {
        fprintf(stderr, "FAIL [Suite 5]: exact-malloc hybrid_128s round-trip failed\n");
        goto cleanup;
    }

    /* Structural 1-bit tamper offsets for Polaron-128f (standalone & hybrid_128f +64) */
    static const size_t f128_offsets[] = {
        F128_SIG_SALT_OFF, F128_SIG_SALT_OFF + 31U,
        F128_SIG_HCOM_OFF, F128_SIG_HCOM_OFF + 31U,
        F128_SIG_HEVAL_OFF, F128_SIG_HEVAL_OFF + 31U,
        F128_SIG_DELTA0_OFF, F128_SIG_DELTA0_OFF + F128_SIG_DELTA0_LEN - 1U,
        F128_SIG_DALIGN_OFF, F128_SIG_DALIGN_OFF + 90U,
        F128_SIG_DALIGN_OFF + F128_SIG_DALIGN_LEN - 91U, F128_SIG_DALIGN_OFF + F128_SIG_DALIGN_LEN - 1U,
        /* u_tilde & A1_tilde (canonical 1-bit flip -> passes h_com, hits post-h_com crystal check!) */
        F128_SIG_UTILDE_OFF, F128_SIG_UTILDE_OFF + F128_SIG_UTILDE_LEN - 1U,
        F128_SIG_A1_OFF, F128_SIG_A1_OFF + 8U, F128_SIG_A1_OFF + F128_SIG_A1_LEN - 1U,
        /* Tree 0 copath & hidden_lc */
        F128_SIG_TREES_OFF + 0U, F128_SIG_TREES_OFF + 127U,
        F128_SIG_TREES_OFF + 128U, F128_SIG_TREES_OFF + 159U,
        /* Tree 15 copath & hidden_lc */
        F128_SIG_TREES_OFF + 15U * F128_TREE_STRIDE + 0U,
        F128_SIG_TREES_OFF + 15U * F128_TREE_STRIDE + 127U,
        F128_SIG_TREES_OFF + 15U * F128_TREE_STRIDE + 128U,
        F128_SIG_TREES_OFF + 15U * F128_TREE_STRIDE + 159U,
        /* Tree 16 tail copath & hidden_lc */
        F128_SIG_TREES_OFF + 16U * F128_TREE_STRIDE + 0U,
        F128_SIG_TREES_OFF + 16U * F128_TREE_STRIDE + 127U,
        F128_SIG_TREES_OFF + 16U * F128_TREE_STRIDE + 128U,
        F128_SIG_TREES_OFF + 16U * F128_TREE_STRIDE + 159U
    };

    for (size_t i = 0; i < sizeof(f128_offsets) / sizeof(f128_offsets[0]); i++) {
        size_t off = f128_offsets[i];
        int is_f251 = (off >= F128_SIG_DELTA0_OFF && off < F128_SIG_TREES_OFF);

        uint8_t orig_f = sig_f[off];
        sig_f[off] = is_f251 ? flip_1bit_canonical_f251(orig_f) : (uint8_t)(orig_f ^ 0x01U);
        if (polaron128f_verify(sig_f, msg, msg_len, pk_f) != -1) {
            fprintf(stderr, "FAIL [Suite 5]: 128f accepted 1-bit tamper at sig[%zu]\n", off);
            goto cleanup;
        }
        sig_f[off] = orig_f;

        size_t hoff = ED25519_SIG_BYTES + off;
        uint8_t orig_hf = sig_hf[hoff];
        sig_hf[hoff] = is_f251 ? flip_1bit_canonical_f251(orig_hf) : (uint8_t)(orig_hf ^ 0x01U);
        if (polaron_hybrid_128f_verify(sig_hf, msg, msg_len, pk_hf) != -1) {
            fprintf(stderr, "FAIL [Suite 5]: hybrid_128f accepted 1-bit tamper at sig[%zu]\n", hoff);
            goto cleanup;
        }
        sig_hf[hoff] = orig_hf;
    }

    /* Structural 1-bit tamper offsets for Polaron-128s (standalone & hybrid_128s +64) */
    static const size_t s128_offsets[] = {
        S128_SIG_SALT_OFF, S128_SIG_SALT_OFF + 31U,
        S128_SIG_HCOM_OFF, S128_SIG_HCOM_OFF + 31U,
        S128_SIG_HEVAL_OFF, S128_SIG_HEVAL_OFF + 31U,
        S128_SIG_DELTA0_OFF, S128_SIG_DELTA0_OFF + 31U,
        S128_SIG_DALIGN_OFF, S128_SIG_DALIGN_OFF + 66U,
        S128_SIG_DALIGN_OFF + S128_SIG_DALIGN_LEN - 67U, S128_SIG_DALIGN_OFF + S128_SIG_DALIGN_LEN - 1U,
        /* u_tilde & A1_tilde -> passes h_com, hits post-h_com GF(2^136) crystal check! */
        S128_SIG_UTILDE_OFF, S128_SIG_UTILDE_OFF + 17U,
        S128_SIG_A1_OFF, S128_SIG_A1_OFF + 8U, S128_SIG_A1_OFF + 16U,
        /* Tree 0 copath & hidden_lc */
        S128_SIG_TREES_OFF + 0U, S128_SIG_TREES_OFF + 127U,
        S128_SIG_TREES_OFF + 128U, S128_SIG_TREES_OFF + 159U,
        /* Tree 15 copath & hidden_lc */
        S128_SIG_TREES_OFF + 15U * S128_TREE_STRIDE + 0U,
        S128_SIG_TREES_OFF + 15U * S128_TREE_STRIDE + 127U,
        S128_SIG_TREES_OFF + 15U * S128_TREE_STRIDE + 128U,
        S128_SIG_TREES_OFF + 15U * S128_TREE_STRIDE + 159U,
        /* Tree 16 tail copath & hidden_lc */
        S128_SIG_TREES_OFF + 16U * S128_TREE_STRIDE + 0U,
        S128_SIG_TREES_OFF + 16U * S128_TREE_STRIDE + 127U,
        S128_SIG_TREES_OFF + 16U * S128_TREE_STRIDE + 128U,
        S128_SIG_TREES_OFF + 16U * S128_TREE_STRIDE + 159U
    };

    for (size_t i = 0; i < sizeof(s128_offsets) / sizeof(s128_offsets[0]); i++) {
        size_t off = s128_offsets[i];

        sig_s[off] ^= 0x01U;
        if (polaron128s_verify(sig_s, msg, msg_len, pk_s) != -1) {
            fprintf(stderr, "FAIL [Suite 5]: 128s accepted 1-bit tamper at sig[%zu]\n", off);
            goto cleanup;
        }
        sig_s[off] ^= 0x01U;

        size_t hoff = ED25519_SIG_BYTES + off;
        sig_hs[hoff] ^= 0x01U;
        if (polaron_hybrid_128s_verify(sig_hs, msg, msg_len, pk_hs) != -1) {
            fprintf(stderr, "FAIL [Suite 5]: hybrid_128s accepted 1-bit tamper at sig[%zu]\n", hoff);
            goto cleanup;
        }
        sig_hs[hoff] ^= 0x01U;
    }

    /* Ed25519 sig half (R & S) and BOTH halves of hybrid PKs + standalone PKs */
    static const size_t ed_sig_offs[4] = { 0U, 31U, 32U, 63U };
    for (size_t i = 0; i < 4U; i++) {
        sig_hf[ed_sig_offs[i]] ^= 0x01U;
        if (polaron_hybrid_128f_verify(sig_hf, msg, msg_len, pk_hf) != -1) {
            fprintf(stderr, "FAIL [Suite 5]: hybrid_128f accepted Ed25519 sig tamper\n");
            goto cleanup;
        }
        sig_hf[ed_sig_offs[i]] ^= 0x01U;

        sig_hs[ed_sig_offs[i]] ^= 0x01U;
        if (polaron_hybrid_128s_verify(sig_hs, msg, msg_len, pk_hs) != -1) {
            fprintf(stderr, "FAIL [Suite 5]: hybrid_128s accepted Ed25519 sig tamper\n");
            goto cleanup;
        }
        sig_hs[ed_sig_offs[i]] ^= 0x01U;
    }

    static const size_t pk_hf_offs[5] = { 0U, 31U, 32U, 64U, POLARON_HYBRID_128F_PK_BYTES - 1U };
    for (size_t i = 0; i < 5U; i++) {
        size_t o = pk_hf_offs[i];
        uint8_t orig = pk_hf[o];
        pk_hf[o] = (o >= 64U) ? flip_1bit_canonical_f251(orig) : (uint8_t)(orig ^ 0x01U);
        if (polaron_hybrid_128f_verify(sig_hf, msg, msg_len, pk_hf) != -1) {
            fprintf(stderr, "FAIL [Suite 5]: hybrid_128f accepted PK tamper at %zu\n", o);
            goto cleanup;
        }
        pk_hf[o] = orig;
    }

    static const size_t pk_hs_offs[5] = { 0U, 31U, 32U, 64U, POLARON_HYBRID_128S_PK_BYTES - 1U };
    for (size_t i = 0; i < 5U; i++) {
        size_t o = pk_hs_offs[i];
        pk_hs[o] ^= 0x01U;
        if (polaron_hybrid_128s_verify(sig_hs, msg, msg_len, pk_hs) != -1) {
            fprintf(stderr, "FAIL [Suite 5]: hybrid_128s accepted PK tamper at %zu\n", o);
            goto cleanup;
        }
        pk_hs[o] ^= 0x01U;
    }

    /* Standalone PK 1-bit tamper */
    pk_f[0] ^= 0x01U;
    if (polaron128f_verify(sig_f, msg, msg_len, pk_f) != -1) goto cleanup;
    pk_f[0] ^= 0x01U;
    uint8_t orig_v = pk_f[87];
    pk_f[87] = flip_1bit_canonical_f251(orig_v);
    if (polaron128f_verify(sig_f, msg, msg_len, pk_f) != -1) goto cleanup;
    pk_f[87] = orig_v;

    pk_s[0] ^= 0x01U;
    if (polaron128s_verify(sig_s, msg, msg_len, pk_s) != -1) goto cleanup;
    pk_s[0] ^= 0x01U;
    pk_s[63] ^= 0x01U;
    if (polaron128s_verify(sig_s, msg, msg_len, pk_s) != -1) goto cleanup;
    pk_s[63] ^= 0x01U;

    /* Cross-profile substitution & component stripping */
    {
        uint8_t pad_pk_f[POLARON128F_PK_BYTES];
        uint8_t pad_sig_f[POLARON128F_SIG_BYTES];
        memset(pad_pk_f, 0, sizeof(pad_pk_f));
        memset(pad_sig_f, 0, sizeof(pad_sig_f));
        memcpy(pad_pk_f, pk_s, POLARON128S_PK_BYTES);
        memcpy(pad_sig_f, sig_s, POLARON128S_SIG_BYTES);

        if (polaron128f_verify(pad_sig_f, msg, msg_len, pad_pk_f) != -1 ||
            polaron128s_verify(sig_f, msg, msg_len, pk_f) != -1) {
            fprintf(stderr, "FAIL [Suite 5]: cross-profile 128f<->128s accepted\n");
            goto cleanup;
        }

        uint8_t pad_pk_hf[POLARON_HYBRID_128F_PK_BYTES];
        uint8_t pad_sig_hf[POLARON_HYBRID_128F_SIG_BYTES];
        memset(pad_pk_hf, 0, sizeof(pad_pk_hf));
        memset(pad_sig_hf, 0, sizeof(pad_sig_hf));
        memcpy(pad_pk_hf, pk_hs, POLARON_HYBRID_128S_PK_BYTES);
        memcpy(pad_sig_hf, sig_hs, POLARON_HYBRID_128S_SIG_BYTES);

        if (polaron_hybrid_128f_verify(pad_sig_hf, msg, msg_len, pad_pk_hf) != -1 ||
            polaron_hybrid_128s_verify(sig_hf, msg, msg_len, pk_hf) != -1) {
            fprintf(stderr, "FAIL [Suite 5]: cross-profile hybrid_128f<->hybrid_128s accepted\n");
            goto cleanup;
        }

        /* Component stripping: hybrid components MUST NOT verify standalone on raw msg */
        if (ed25519_verify(sig_hf, msg, msg_len, pk_hf) != -1 ||
            polaron128f_verify(sig_hf + ED25519_SIG_BYTES, msg, msg_len, pk_hf + ED25519_PK_BYTES) != -1 ||
            ed25519_verify(sig_hs, msg, msg_len, pk_hs) != -1 ||
            polaron128s_verify(sig_hs + ED25519_SIG_BYTES, msg, msg_len, pk_hs + ED25519_PK_BYTES) != -1) {
            fprintf(stderr, "FAIL [Suite 5]: hybrid component stripping succeeded\n");
            goto cleanup;
        }

        /* Reverse splice: standalone Ed25519 + standalone Polaron concatenated into fake hybrid */
        uint8_t ed_pk[32], ed_sig[64];
        ed25519_keygen_seed(ed_pk, seed);
        ed25519_sign(ed_sig, msg, msg_len, seed, ed_pk);

        uint8_t splice_pk_f[POLARON_HYBRID_128F_PK_BYTES];
        uint8_t splice_sig_f[POLARON_HYBRID_128F_SIG_BYTES];
        memcpy(splice_pk_f, ed_pk, 32U);
        memcpy(splice_pk_f + 32U, pk_f, POLARON128F_PK_BYTES);
        memcpy(splice_sig_f, ed_sig, 64U);
        memcpy(splice_sig_f + 64U, sig_f, POLARON128F_SIG_BYTES);
        if (polaron_hybrid_128f_verify(splice_sig_f, msg, msg_len, splice_pk_f) != -1) {
            fprintf(stderr, "FAIL [Suite 5]: spliced standalone->hybrid_128f accepted\n");
            goto cleanup;
        }

        uint8_t splice_pk_s[POLARON_HYBRID_128S_PK_BYTES];
        uint8_t splice_sig_s[POLARON_HYBRID_128S_SIG_BYTES];
        memcpy(splice_pk_s, ed_pk, 32U);
        memcpy(splice_pk_s + 32U, pk_s, POLARON128S_PK_BYTES);
        memcpy(splice_sig_s, ed_sig, 64U);
        memcpy(splice_sig_s + 64U, sig_s, POLARON128S_SIG_BYTES);
        if (polaron_hybrid_128s_verify(splice_sig_s, msg, msg_len, splice_pk_s) != -1) {
            fprintf(stderr, "FAIL [Suite 5]: spliced standalone->hybrid_128s accepted\n");
            goto cleanup;
        }
    }

    rc = 0;
    printf("  [PASS] Suite 5: Exact-size malloc + full structural 1-bit tamper (incl. post-h_com A1_tilde) & stripping\n");

cleanup:
    free(seed); free(opt_rand); free(msg);
    free(pk_f); free(sk_f); free(sig_f);
    free(pk_s); free(sk_s); free(sig_s);
    free(pk_hf); free(sk_hf); free(sig_hf);
    free(pk_hs); free(sk_hs); free(sig_hs);
    return rc;
}

/* =========================================================================
 * Suite 6: Ed25519 strict canonical & ALL 8 small-order (torsion) points
 *          (standalone ed25519_verify + hybrid_128f + hybrid_128s)
 * ========================================================================= */

static int test_suite6_ed25519_canonical_and_torsion(void) {
    static const uint8_t L_ORD[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    };

    /* Canonical encodings of ALL 8 points in the Ed25519 8-torsion subgroup E[8] */
    static const uint8_t TORSION8[8][32] = {
        /* k=0, order 1: (0, 1) */
        { 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
        /* k=1, order 8 */
        { 0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
          0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a },
        /* k=2, order 4: y = 0, sign = 1 */
        { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80 },
        /* k=3, order 8 */
        { 0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
          0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05 },
        /* k=4, order 2: (0, p - 1) */
        { 0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
          0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f },
        /* k=5, order 8 */
        { 0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
          0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x85 },
        /* k=6, order 4: y = 0, sign = 0 */
        { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
        /* k=7, order 8 */
        { 0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
          0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa }
    };

    /* 1-byte witness messages making [0]B == R + [k]A hold algebraically mod E[8]:
     *   msg_k0[i]: R = T[0], A = T[i] => (SHA512(R||A||m) mod L) % 8 == 0 => R + k*A = O
     *   msg_k7[i]: R = T[i], A = T[i] => (SHA512(R||A||m) mod L) % 8 == 7 => T[i] + 7*T[i] = O */
    static const uint8_t msg_k0[8] = { 6U, 13U, 7U, 8U, 1U, 2U, 4U, 0U };
    static const uint8_t msg_k7[8] = { 3U, 10U, 0U, 4U, 6U, 5U, 9U, 0U };

    /* Verify all 8 torsion points are distinct */
    for (size_t i = 0; i < 8U; i++) {
        for (size_t j = i + 1U; j < 8U; j++) {
            if (memcmp(TORSION8[i], TORSION8[j], 32U) == 0) {
                fprintf(stderr, "FAIL [Suite 6]: duplicate torsion point %zu == %zu\n", i, j);
                return -1;
            }
        }
    }

    /* Base RFC 8032 Test 1 keypair & valid empty-message signature (S[31] = 0x0b so S+L fits < 2^256) */
    static const uint8_t rfc_sk[32] = {
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
    };
    uint8_t ed_pk[32], ed_sig[64];
    ed25519_keygen_seed(ed_pk, rfc_sk);
    ed25519_sign(ed_sig, NULL, 0U, rfc_sk, ed_pk);
    if (ed25519_verify(ed_sig, NULL, 0U, ed_pk) != 0) {
        fprintf(stderr, "FAIL [Suite 6]: base RFC 8032 Ed25519 verify failed\n");
        return -1;
    }

    /* 1. Non-canonical S checks: S = L, S = L+1, S = S_valid + L, S = 0xFF..FF */
    uint8_t bad_sig[64], bad_pk[32];

    /* S = L */
    memcpy(bad_sig, ed_sig, 64U);
    memcpy(bad_sig + 32U, L_ORD, 32U);
    if (ed25519_verify(bad_sig, NULL, 0U, ed_pk) != -1) {
        fprintf(stderr, "FAIL [Suite 6]: Ed25519 accepted S == L\n");
        return -1;
    }

    /* S = L + 1 */
    bad_sig[32] = (uint8_t)(L_ORD[0] + 1U);
    if (ed25519_verify(bad_sig, NULL, 0U, ed_pk) != -1) {
        fprintf(stderr, "FAIL [Suite 6]: Ed25519 accepted S == L + 1\n");
        return -1;
    }

    /* S = S_valid + L */
    memcpy(bad_sig, ed_sig, 64U);
    unsigned int carry = 0U;
    for (size_t i = 0; i < 32U; i++) {
        unsigned int sum = (unsigned int)bad_sig[32U + i] + (unsigned int)L_ORD[i] + carry;
        bad_sig[32U + i] = (uint8_t)(sum & 0xFFU);
        carry = sum >> 8;
    }
    if (ed25519_verify(bad_sig, NULL, 0U, ed_pk) != -1) {
        fprintf(stderr, "FAIL [Suite 6]: Ed25519 accepted S == S_valid + L\n");
        return -1;
    }

    /* S = 0xFF..FF */
    memcpy(bad_sig, ed_sig, 64U);
    memset(bad_sig + 32U, 0xFF, 32U);
    if (ed25519_verify(bad_sig, NULL, 0U, ed_pk) != -1) {
        fprintf(stderr, "FAIL [Suite 6]: Ed25519 accepted S == 0xFF..FF\n");
        return -1;
    }

    /* 2. Non-canonical y (y = p, y = p|sign=1, y = p+1), x==0 && sign==1, off-curve y */
    uint8_t bad_pts[8][32];
    /* [0] y = p, sign = 0 */
    memset(bad_pts[0], 0xFF, 32U); bad_pts[0][0] = 0xED; bad_pts[0][31] = 0x7F;
    /* [1] y = p, sign = 1 */
    memset(bad_pts[1], 0xFF, 32U); bad_pts[1][0] = 0xED; bad_pts[1][31] = 0xFF;
    /* [2] y = p + 1, sign = 0 */
    memset(bad_pts[2], 0xFF, 32U); bad_pts[2][0] = 0xEE; bad_pts[2][31] = 0x7F;
    /* [3] y = p + 1, sign = 1 */
    memset(bad_pts[3], 0xFF, 32U); bad_pts[3][0] = 0xEE; bad_pts[3][31] = 0xFF;
    /* [4] y = 1, x == 0 && sign == 1 */
    memset(bad_pts[4], 0x00, 32U); bad_pts[4][0] = 0x01; bad_pts[4][31] = 0x80;
    /* [5] y = p - 1, x == 0 && sign == 1 */
    memset(bad_pts[5], 0xFF, 32U); bad_pts[5][0] = 0xEC; bad_pts[5][31] = 0xFF;
    /* [6] off-curve y = 2, sign = 0 */
    memset(bad_pts[6], 0x00, 32U); bad_pts[6][0] = 0x02; bad_pts[6][31] = 0x00;
    /* [7] off-curve y = 2, sign = 1 */
    memset(bad_pts[7], 0x00, 32U); bad_pts[7][0] = 0x02; bad_pts[7][31] = 0x80;

    for (size_t i = 0; i < 8U; i++) {
        memcpy(bad_pk, bad_pts[i], 32U);
        if (ed25519_verify(ed_sig, NULL, 0U, bad_pk) != -1) {
            fprintf(stderr, "FAIL [Suite 6]: Ed25519 accepted invalid PK encoding #%zu\n", i);
            return -1;
        }
        memcpy(bad_sig, ed_sig, 64U);
        memcpy(bad_sig, bad_pts[i], 32U);
        if (ed25519_verify(bad_sig, NULL, 0U, ed_pk) != -1) {
            fprintf(stderr, "FAIL [Suite 6]: Ed25519 accepted invalid R encoding #%zu\n", i);
            return -1;
        }
    }

    /* 3. ALL 8 small-order torsion points in standalone ed25519_verify */
    for (size_t i = 0; i < 8U; i++) {
        uint8_t tsig[64];
        memset(tsig + 32U, 0, 32U); /* S = 0 */

        /* (a) A = T[i], R = T[0], S = 0 with algebraic witness msg_k0[i] */
        memcpy(tsig, TORSION8[0], 32U);
        if (ed25519_verify(tsig, &msg_k0[i], 1U, TORSION8[i]) != -1) {
            fprintf(stderr, "FAIL [Suite 6]: ed25519_verify accepted torsion A=T[%zu], R=T[0], S=0\n", i);
            return -1;
        }

        /* (b) A = T[i], R = T[i], S = 0 with algebraic witness msg_k7[i] */
        memcpy(tsig, TORSION8[i], 32U);
        if (ed25519_verify(tsig, &msg_k7[i], 1U, TORSION8[i]) != -1) {
            fprintf(stderr, "FAIL [Suite 6]: ed25519_verify accepted torsion A=T[%zu], R=T[%zu], S=0\n", i, i);
            return -1;
        }

        /* (c) A = T[0], R = T[i], S = 0 */
        memcpy(tsig, TORSION8[i], 32U);
        const uint8_t m = 0x42U;
        if (ed25519_verify(tsig, &m, 1U, TORSION8[0]) != -1) {
            fprintf(stderr, "FAIL [Suite 6]: ed25519_verify accepted torsion A=T[0], R=T[%zu], S=0\n", i);
            return -1;
        }

        /* (d) Valid PK + torsion R, S = 0 */
        if (ed25519_verify(tsig, &m, 1U, ed_pk) != -1) {
            fprintf(stderr, "FAIL [Suite 6]: ed25519_verify accepted valid PK with torsion R=T[%zu]\n", i);
            return -1;
        }
    }

    /* 4. ALL 8 torsion points in BOTH Hybrid-128f AND Hybrid-128s with VALID Polaron sig half! */
    uint8_t pq_seed[32], opt_rand[32];
    rng_bytes(pq_seed, sizeof(pq_seed));
    rng_bytes(opt_rand, sizeof(opt_rand));

    uint8_t pq_pk_f[POLARON128F_PK_BYTES], pq_sk_f[POLARON128F_SK_BYTES];
    uint8_t pq_pk_s[POLARON128S_PK_BYTES], pq_sk_s[POLARON128S_SK_BYTES];
    if (polaron128f_keygen_seed(pq_pk_f, pq_sk_f, pq_seed) != 0 ||
        polaron128s_keygen_seed(pq_pk_s, pq_sk_s, pq_seed) != 0) {
        fprintf(stderr, "FAIL [Suite 6]: PQ keygen failed\n");
        return -1;
    }

    const uint8_t hmsg[] = "Hybrid torsion rejection check";
    const size_t hmsg_len = sizeof(hmsg) - 1U;

    for (size_t i = 0; i < 8U; i++) {
        /* Hybrid-128f with torsion Ed25519 PK + valid Polaron-128f half */
        uint8_t hpk_f[POLARON_HYBRID_128F_PK_BYTES];
        uint8_t hsig_f[POLARON_HYBRID_128F_SIG_BYTES];
        uint8_t mp_f[30U + POLARON_HYBRID_128F_PK_BYTES + 32U];
        memcpy(hpk_f, TORSION8[i], 32U);
        memcpy(hpk_f + 32U, pq_pk_f, POLARON128F_PK_BYTES);
        build_hybrid_mprime_test(mp_f, "POLARON-HYBRID-ED25519-128F-V1", hpk_f, sizeof(hpk_f), hmsg, hmsg_len);
        if (polaron128f_sign_hedged(hsig_f + 64U, mp_f, sizeof(mp_f), pq_sk_f, opt_rand) != 0) {
            return -1;
        }
        memset(hsig_f + 32U, 0, 32U); /* S = 0 */
        memcpy(hsig_f, TORSION8[0], 32U);
        if (polaron_hybrid_128f_verify(hsig_f, hmsg, hmsg_len, hpk_f) != -1) {
            fprintf(stderr, "FAIL [Suite 6]: hybrid_128f accepted torsion A=T[%zu], R=T[0], S=0\n", i);
            return -1;
        }
        memcpy(hsig_f, TORSION8[i], 32U);
        if (polaron_hybrid_128f_verify(hsig_f, hmsg, hmsg_len, hpk_f) != -1) {
            fprintf(stderr, "FAIL [Suite 6]: hybrid_128f accepted torsion A=T[%zu], R=T[%zu], S=0\n", i, i);
            return -1;
        }

        /* Hybrid-128s with torsion Ed25519 PK + valid Polaron-128s half */
        uint8_t hpk_s[POLARON_HYBRID_128S_PK_BYTES];
        uint8_t hsig_s[POLARON_HYBRID_128S_SIG_BYTES];
        uint8_t mp_s[30U + POLARON_HYBRID_128S_PK_BYTES + 32U];
        memcpy(hpk_s, TORSION8[i], 32U);
        memcpy(hpk_s + 32U, pq_pk_s, POLARON128S_PK_BYTES);
        build_hybrid_mprime_test(mp_s, "POLARON-HYBRID-ED25519-128S-V1", hpk_s, sizeof(hpk_s), hmsg, hmsg_len);
        if (polaron128s_sign_hedged(hsig_s + 64U, mp_s, sizeof(mp_s), pq_sk_s, opt_rand) != 0) {
            return -1;
        }
        memset(hsig_s + 32U, 0, 32U); /* S = 0 */
        memcpy(hsig_s, TORSION8[0], 32U);
        if (polaron_hybrid_128s_verify(hsig_s, hmsg, hmsg_len, hpk_s) != -1) {
            fprintf(stderr, "FAIL [Suite 6]: hybrid_128s accepted torsion A=T[%zu], R=T[0], S=0\n", i);
            return -1;
        }
        memcpy(hsig_s, TORSION8[i], 32U);
        if (polaron_hybrid_128s_verify(hsig_s, hmsg, hmsg_len, hpk_s) != -1) {
            fprintf(stderr, "FAIL [Suite 6]: hybrid_128s accepted torsion A=T[%zu], R=T[%zu], S=0\n", i, i);
            return -1;
        }
    }

    /* 5. Hybrid non-canonical S = S_valid + L and S = L (Polaron half remains valid!) */
    {
        uint8_t hpk_f[POLARON_HYBRID_128F_PK_BYTES], hsk_f[32], hsig_f[POLARON_HYBRID_128F_SIG_BYTES];
        uint8_t hpk_s[POLARON_HYBRID_128S_PK_BYTES], hsk_s[32], hsig_s[POLARON_HYBRID_128S_SIG_BYTES];
        if (polaron_hybrid_128f_keygen_seed(hpk_f, hsk_f, pq_seed) != 0 ||
            polaron_hybrid_128f_sign_hedged(hsig_f, hmsg, hmsg_len, hsk_f, opt_rand) != 0 ||
            polaron_hybrid_128s_keygen_seed(hpk_s, hsk_s, pq_seed) != 0 ||
            polaron_hybrid_128s_sign_hedged(hsig_s, hmsg, hmsg_len, hsk_s, opt_rand) != 0) {
            return -1;
        }
        /* S = S_valid + L on Hybrid-128f */
        uint8_t mal_f[POLARON_HYBRID_128F_SIG_BYTES];
        memcpy(mal_f, hsig_f, sizeof(mal_f));
        unsigned int c = 0U;
        for (size_t i = 0; i < 32U; i++) {
            unsigned int s = (unsigned int)mal_f[32U + i] + (unsigned int)L_ORD[i] + c;
            mal_f[32U + i] = (uint8_t)(s & 0xFFU);
            c = s >> 8;
        }
        if (polaron_hybrid_128f_verify(mal_f, hmsg, hmsg_len, hpk_f) != -1) {
            fprintf(stderr, "FAIL [Suite 6]: hybrid_128f accepted non-canonical S + L\n");
            return -1;
        }
        memcpy(mal_f + 32U, L_ORD, 32U);
        if (polaron_hybrid_128f_verify(mal_f, hmsg, hmsg_len, hpk_f) != -1) {
            fprintf(stderr, "FAIL [Suite 6]: hybrid_128f accepted S == L\n");
            return -1;
        }
        /* S = S_valid + L on Hybrid-128s */
        uint8_t mal_s[POLARON_HYBRID_128S_SIG_BYTES];
        memcpy(mal_s, hsig_s, sizeof(mal_s));
        c = 0U;
        for (size_t i = 0; i < 32U; i++) {
            unsigned int s = (unsigned int)mal_s[32U + i] + (unsigned int)L_ORD[i] + c;
            mal_s[32U + i] = (uint8_t)(s & 0xFFU);
            c = s >> 8;
        }
        if (polaron_hybrid_128s_verify(mal_s, hmsg, hmsg_len, hpk_s) != -1) {
            fprintf(stderr, "FAIL [Suite 6]: hybrid_128s accepted non-canonical S + L\n");
            return -1;
        }
        memcpy(mal_s + 32U, L_ORD, 32U);
        if (polaron_hybrid_128s_verify(mal_s, hmsg, hmsg_len, hpk_s) != -1) {
            fprintf(stderr, "FAIL [Suite 6]: hybrid_128s accepted S == L\n");
            return -1;
        }
    }

    printf("  [PASS] Suite 6: Ed25519 strict canonical (S>=L, y>=p, x==0&&sign, off-curve) & ALL 8 torsion points (standalone + hybrid)\n");
    return 0;
}

/* =========================================================================
 * Suite 7: Internal primitive adversarial tests
 *   - polaron_compact_lt251_136 (every rej = 0..136, counts 56/72/73/91/136)
 *   - gf2_136_* (dirty upper bits in hi, edge counts, in-place, SIMD==portable)
 *   - aes128_ctr_prg (32-bit LE counter wrap, tail lengths, SIMD==portable)
 *   - sha512_update(ctx, NULL, 0) after partial block
 * ========================================================================= */

static int check_compact_one(const uint8_t in[136], size_t count, uint32_t hw, const char *tag, size_t rej) {
    uint8_t ref_out[136];
    size_t ref_valid = 0U;
    for (size_t i = 0; i < 136U; i++) {
        if (in[i] < 251U) {
            if (ref_valid < count) {
                ref_out[ref_valid] = in[i];
            }
            ref_valid++;
        }
    }
    size_t ncheck = (ref_valid < count) ? ref_valid : count;

    uint8_t buf_port[160], buf_simd[160];
    memset(buf_port, 0xA5, sizeof(buf_port));
    memset(buf_simd, 0xA5, sizeof(buf_simd));

    polaron_cpu_set_override(0U, 1);
    size_t p_valid = polaron_compact_lt251_136(buf_port + 8U, count, in);
    polaron_cpu_set_override(0U, 0);

    if (p_valid != ref_valid || (ncheck > 0U && memcmp(buf_port + 8U, ref_out, ncheck) != 0)) {
        fprintf(stderr, "FAIL [Suite 7]: compact_lt251 portable mismatch (%s count=%zu rej=%zu got=%zu exp=%zu)\n",
                tag, count, rej, p_valid, ref_valid);
        return -1;
    }
    for (size_t i = 0; i < 8U; i++) {
        if (buf_port[i] != 0xA5U || buf_port[8U + count + i] != 0xA5U) {
            fprintf(stderr, "FAIL [Suite 7]: compact_lt251 portable canary smashed (count=%zu rej=%zu)\n", count, rej);
            return -1;
        }
    }

    if (hw & POLARON_CPU_AVX2) {
        polaron_cpu_set_override(hw, 1);
        size_t s_valid = polaron_compact_lt251_136(buf_simd + 8U, count, in);
        polaron_cpu_set_override(0U, 0);

        if (s_valid != ref_valid || (ncheck > 0U && memcmp(buf_simd + 8U, ref_out, ncheck) != 0)) {
            fprintf(stderr, "FAIL [Suite 7]: compact_lt251 AVX2 mismatch (%s count=%zu rej=%zu got=%zu exp=%zu)\n",
                    tag, count, rej, s_valid, ref_valid);
            return -1;
        }
        for (size_t i = 0; i < 8U; i++) {
            if (buf_simd[i] != 0xA5U || buf_simd[8U + count + i] != 0xA5U) {
                fprintf(stderr, "FAIL [Suite 7]: compact_lt251 AVX2 canary smashed (count=%zu rej=%zu)\n", count, rej);
                return -1;
            }
        }
    }
    return 0;
}

static int gf136_exact_eq(gf2_136 a, gf2_136 b) {
    return (a.lo == b.lo) && (a.mid == b.mid) && (a.hi == b.hi) && ((a.hi >> 8) == 0ULL);
}

static int test_suite7_internal_primitives(uint32_t hw) {
    /* 1. polaron_compact_lt251_136: EVERY rej = 0..136 across counts {56, 72, 73, 91, 136} */
    static const size_t compact_counts[5] = { 56U, 72U, 73U, 91U, 136U };
    uint8_t in[136];

    for (size_t ci = 0; ci < 5U; ci++) {
        size_t count = compact_counts[ci];
        for (size_t rej = 0U; rej <= 136U; rej++) {
            /* Pattern A: prefix-rejected (hardest shift distance == rej!) */
            for (size_t i = 0; i < 136U; i++) {
                in[i] = (i < rej) ? (uint8_t)(251U + (i % 5U)) : (uint8_t)((i * 7U + 3U) % 251U);
            }
            if (check_compact_one(in, count, hw, "prefix", rej) != 0) return -1;

            /* Pattern B: suffix-rejected */
            size_t n_ok = 136U - rej;
            for (size_t i = 0; i < 136U; i++) {
                in[i] = (i < n_ok) ? (uint8_t)((i * 11U + 1U) % 251U) : (uint8_t)(251U + (i % 5U));
            }
            if (check_compact_one(in, count, hw, "suffix", rej) != 0) return -1;

            /* Pattern C: alternating / spread rejections */
            size_t placed_rej = 0U;
            size_t placed_ok = 0U;
            for (size_t i = 0; i < 136U; i++) {
                int put_rej = 0;
                if (placed_rej < rej && placed_ok < n_ok) {
                    put_rej = (int)(i & 1U);
                } else if (placed_rej < rej) {
                    put_rej = 1;
                }
                if (put_rej) {
                    in[i] = (uint8_t)(251U + ((placed_rej + i) % 5U));
                    placed_rej++;
                } else {
                    in[i] = (uint8_t)((i * 13U + 5U) % 251U);
                    placed_ok++;
                }
            }
            if (check_compact_one(in, count, hw, "alternating", rej) != 0) return -1;
        }
    }

    /* 2. gf2_136_* dirty upper hi bits, edge counts, in-place aliasing, SIMD == portable */
    static const size_t gf_counts[6] = { 0U, 1U, 2U, 3U, 255U, 256U };
    gf2_136 a_clean[256], b_clean[256], a_dirty[256], b_dirty[256];
    for (size_t i = 0; i < 256U; i++) {
        a_clean[i].lo  = rng_u64();
        a_clean[i].mid = rng_u64();
        a_clean[i].hi  = rng_u64() & 0xFFULL;
        b_clean[i].lo  = rng_u64();
        b_clean[i].mid = rng_u64();
        b_clean[i].hi  = rng_u64() & 0xFFULL;

        a_dirty[i] = a_clean[i];
        b_dirty[i] = b_clean[i];
        a_dirty[i].hi |= 0xFFFFFFFFFFFFFF00ULL;
        b_dirty[i].hi |= 0xDEADBEEFCAFEBA00ULL;
    }

    for (size_t gi = 0; gi < 6U; gi++) {
        size_t n = gf_counts[gi];
        gf2_136 ref_batch[256], got_batch[256], inplace[256];

        /* Portable clean reference */
        polaron_cpu_set_override(0U, 1);
        gf2_136_mul_batch(ref_batch, a_clean, b_clean, n);
        gf2_136 ref_ip = gf2_136_inner_prod(a_clean, b_clean, n);

        /* Portable dirty + in-place + scalar mul/sq/add */
        gf2_136_mul_batch(got_batch, a_dirty, b_dirty, n);
        gf2_136 dirty_ip = gf2_136_inner_prod(a_dirty, b_dirty, n);
        if (!gf136_exact_eq(ref_ip, dirty_ip)) {
            fprintf(stderr, "FAIL [Suite 7]: gf2_136 portable dirty inner_prod mismatch (n=%zu)\n", n);
            polaron_cpu_set_override(0U, 0);
            return -1;
        }
        if (n == 0U && (ref_ip.lo != 0ULL || ref_ip.mid != 0ULL || ref_ip.hi != 0ULL)) {
            fprintf(stderr, "FAIL [Suite 7]: gf2_136 inner_prod(n=0) non-zero\n");
            polaron_cpu_set_override(0U, 0);
            return -1;
        }
        if (n > 0U) {
            memcpy(inplace, a_dirty, n * sizeof(gf2_136));
            gf2_136_mul_batch(inplace, inplace, b_dirty, n);
        }
        for (size_t i = 0; i < n; i++) {
            gf2_136 m_d = gf2_136_mul(a_dirty[i], b_dirty[i]);
            gf2_136 s_c = gf2_136_sq(a_clean[i]);
            gf2_136 s_d = gf2_136_sq(a_dirty[i]);
            gf2_136 add_c = gf2_136_add(a_clean[i], b_clean[i]);
            gf2_136 add_d = gf2_136_add(a_dirty[i], b_dirty[i]);
            if (!gf136_exact_eq(ref_batch[i], got_batch[i]) ||
                !gf136_exact_eq(ref_batch[i], inplace[i]) ||
                !gf136_exact_eq(ref_batch[i], m_d) ||
                !gf136_exact_eq(s_c, s_d) ||
                !gf136_exact_eq(add_c, add_d)) {
                fprintf(stderr, "FAIL [Suite 7]: gf2_136 portable dirty/inplace mismatch (n=%zu i=%zu)\n", n, i);
                polaron_cpu_set_override(0U, 0);
                return -1;
            }
        }

        if (hw & POLARON_CPU_PCLMUL) {
            polaron_cpu_set_override(hw, 1);
            gf2_136_mul_batch(got_batch, a_dirty, b_dirty, n);
            gf2_136 hw_ip = gf2_136_inner_prod(a_dirty, b_dirty, n);
            if (!gf136_exact_eq(ref_ip, hw_ip)) {
                fprintf(stderr, "FAIL [Suite 7]: gf2_136 PCLMUL dirty inner_prod mismatch (n=%zu)\n", n);
                polaron_cpu_set_override(0U, 0);
                return -1;
            }
            if (n > 0U) {
                memcpy(inplace, a_dirty, n * sizeof(gf2_136));
                gf2_136_mul_batch(inplace, inplace, b_dirty, n);
            }
            for (size_t i = 0; i < n; i++) {
                gf2_136 m_hw = gf2_136_mul(a_dirty[i], b_dirty[i]);
                gf2_136 s_hw = gf2_136_sq(a_dirty[i]);
                gf2_136 s_ref = gf2_136_mul(a_clean[i], a_clean[i]);
                if (!gf136_exact_eq(ref_batch[i], got_batch[i]) ||
                    !gf136_exact_eq(ref_batch[i], inplace[i]) ||
                    !gf136_exact_eq(ref_batch[i], m_hw) ||
                    !gf136_exact_eq(s_ref, s_hw)) {
                    fprintf(stderr, "FAIL [Suite 7]: gf2_136 PCLMUL dirty/inplace mismatch (n=%zu i=%zu)\n", n, i);
                    polaron_cpu_set_override(0U, 0);
                    return -1;
                }
            }
        }
        polaron_cpu_set_override(0U, 0);
    }

    /* 3. aes128_ctr_prg counter wrap (0xFFFFFFFE -> 0xFFFFFFFF -> 0x00000000 -> ...) */
    uint8_t aes_key[16];
    rng_bytes(aes_key, sizeof(aes_key));
    uint8_t iv[16] = {
        0xFE, 0xFF, 0xFF, 0xFF,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC
    };
    static const size_t ctr_lens[8] = { 0U, 1U, 15U, 16U, 17U, 63U, 64U, 65U };

    /* Build ground-truth 80-byte keystream via single-block ECB with 32-bit LE counter wrap */
    uint8_t ctr_ref[80];
    aes128_ctx ctx_port, ctx_hw;
    polaron_cpu_set_override(0U, 1);
    aes128_init(&ctx_port, aes_key);
    for (uint32_t blk = 0; blk < 5U; blk++) {
        uint8_t ctr_blk[16];
        memcpy(ctr_blk, iv, 16U);
        uint32_t w = 0xFFFFFFFEU + blk; /* unsigned 32-bit wrap */
        ctr_blk[0] = (uint8_t)(w);
        ctr_blk[1] = (uint8_t)(w >> 8);
        ctr_blk[2] = (uint8_t)(w >> 16);
        ctr_blk[3] = (uint8_t)(w >> 24);
        aes128_ecb_encrypt(&ctx_port, ctr_ref + (size_t)blk * 16U, ctr_blk);
    }

    for (size_t li = 0; li < 8U; li++) {
        size_t L = ctr_lens[li];
        uint8_t out_port[96], out_hw[96];
        memset(out_port, 0xA5, sizeof(out_port));
        memset(out_hw, 0xA5, sizeof(out_hw));

        polaron_cpu_set_override(0U, 1);
        aes128_ctr_prg(&ctx_port, iv, out_port + 8U, L);
        if ((L > 0U && memcmp(out_port + 8U, ctr_ref, L) != 0) ||
            out_port[7] != 0xA5U || out_port[8U + L] != 0xA5U) {
            fprintf(stderr, "FAIL [Suite 7]: aes128_ctr_prg portable wrap/canary mismatch (len=%zu)\n", L);
            polaron_cpu_set_override(0U, 0);
            return -1;
        }

        if (hw & POLARON_CPU_AES) {
            polaron_cpu_set_override(hw, 1);
            aes128_init(&ctx_hw, aes_key);
            aes128_ctr_prg(&ctx_hw, iv, out_hw + 8U, L);
            if ((L > 0U && memcmp(out_hw + 8U, ctr_ref, L) != 0) ||
                out_hw[7] != 0xA5U || out_hw[8U + L] != 0xA5U) {
                fprintf(stderr, "FAIL [Suite 7]: aes128_ctr_prg AES-NI wrap/canary mismatch (len=%zu)\n", L);
                polaron_cpu_set_override(0U, 0);
                return -1;
            }
        }
    }
    polaron_cpu_set_override(0U, 0);

    /* 4. sha512_update(&ctx, NULL, 0) after partial block == sha512_once */
    uint8_t sha_msg[200];
    rng_bytes(sha_msg, sizeof(sha_msg));
    uint8_t sha_ref[64], sha_got[64];
    sha512_once(sha_ref, sha_msg, sizeof(sha_msg));

    sha512_ctx sctx;
    sha512_init(&sctx);
    sha512_update(&sctx, NULL, 0U);
    sha512_update(&sctx, sha_msg, 17U);           /* partial block: buf_len = 17 */
    sha512_update(&sctx, NULL, 0U);               /* MUST NOT call memcpy(..., NULL, 0) */
    sha512_update(&sctx, sha_msg + 17U, 111U);    /* completes 128-byte block: buf_len = 0 */
    sha512_update(&sctx, NULL, 0U);
    sha512_update(&sctx, sha_msg + 128U, 72U);    /* partial block: buf_len = 72 */
    sha512_update(&sctx, NULL, 0U);
    sha512_final(sha_got, &sctx);
    if (memcmp(sha_got, sha_ref, 64U) != 0) {
        fprintf(stderr, "FAIL [Suite 7]: sha512_update(NULL, 0) mismatch vs sha512_once\n");
        return -1;
    }

    printf("  [PASS] Suite 7: Internal primitives (compact_lt251 rej=0..136, gf2_136 dirty/edge, aes128 wrap, sha512 NULL/0)\n");
    return 0;
}

/* =========================================================================
 * Suite 8: Deterministic randomized round-trip stress loop (SIMD vs Portable)
 * ========================================================================= */

static int test_suite8_randomized_roundtrip(uint32_t hw) {
    const int iters = 12;
    uint8_t msg[4096];

    for (int p = 0; p < PROF_COUNT; p++) {
        size_t pk_len  = profile_pk_bytes(p);
        size_t sig_len = profile_sig_bytes(p);

        for (int iter = 0; iter < iters; iter++) {
            uint8_t seed[32], opt_rand[32];
            rng_bytes(seed, sizeof(seed));
            rng_bytes(opt_rand, sizeof(opt_rand));
            size_t msg_len = (size_t)(rng_u64() % 4097ULL);
            if (msg_len > 0U) {
                rng_bytes(msg, msg_len);
            }

            uint8_t pk_a[POLARON_HYBRID_128F_PK_BYTES], sk_a[32];
            uint8_t sig_a[POLARON_HYBRID_128F_SIG_BYTES];

            polaron_cpu_set_override(0U, 0);
            if (prof_keygen(p, pk_a, sk_a, seed) != 0 ||
                prof_sign(p, sig_a, msg, msg_len, sk_a, opt_rand) != 0 ||
                prof_verify(p, sig_a, msg, msg_len, pk_a) != 0) {
                fprintf(stderr, "FAIL [Suite 8]: %s iter %d (len=%zu) round-trip failed\n",
                        profile_name(p), iter, msg_len);
                return -1;
            }

            /* Random 1-bit tamper in sig MUST reject */
            size_t flip_byte = (size_t)(rng_u64() % sig_len);
            uint8_t flip_mask = (uint8_t)(1U << (rng_u64() & 7ULL));
            sig_a[flip_byte] ^= flip_mask;
            if (prof_verify(p, sig_a, msg, msg_len, pk_a) != -1) {
                fprintf(stderr, "FAIL [Suite 8]: %s iter %d accepted random 1-bit tamper at %zu\n",
                        profile_name(p), iter, flip_byte);
                return -1;
            }
            sig_a[flip_byte] ^= flip_mask;

            /* Toggle portable fallback on 3 iterations per profile when SIMD is present */
            if (hw != 0U && (iter % 4) == 0) {
                uint8_t pk_p[POLARON_HYBRID_128F_PK_BYTES], sk_p[32];
                uint8_t sig_p[POLARON_HYBRID_128F_SIG_BYTES];

                polaron_cpu_set_override(0U, 1);
                int rc_kg = prof_keygen(p, pk_p, sk_p, seed);
                int rc_sg = prof_sign(p, sig_p, msg, msg_len, sk_p, opt_rand);
                int rc_vp = prof_verify(p, sig_a, msg, msg_len, pk_p);
                polaron_cpu_set_override(0U, 0);
                int rc_vs = prof_verify(p, sig_p, msg, msg_len, pk_a);

                if (rc_kg != 0 || rc_sg != 0 || rc_vp != 0 || rc_vs != 0 ||
                    memcmp(pk_a, pk_p, pk_len) != 0 ||
                    memcmp(sig_a, sig_p, sig_len) != 0) {
                    fprintf(stderr, "FAIL [Suite 8]: %s iter %d SIMD != Portable parity mismatch\n",
                            profile_name(p), iter);
                    return -1;
                }
            }
        }
    }

    printf("  [PASS] Suite 8: Randomized round-trip stress (12 iters x 4 profiles, random tamper & SIMD==Portable)\n");
    return 0;
}

/* =========================================================================
 * Main Entry Point
 * ========================================================================= */

int main(void) {
    uint32_t hw = polaron_cpu_features();

    printf("==========================================================================\n");
    printf("libpolaron C99 Stress & Hardening Suite (seed=0x%016" PRIx64 ")\n", (uint64_t)STRESS_PRNG_SEED);
    printf("Detected CPU SIMD: AVX2=%s  AES-NI=%s  PCLMULQDQ=%s\n",
           (hw & POLARON_CPU_AVX2)   ? "YES" : "NO",
           (hw & POLARON_CPU_AES)    ? "YES" : "NO",
           (hw & POLARON_CPU_PCLMUL) ? "YES" : "NO");
    printf("==========================================================================\n");

    if (test_suite1_null_and_zeroize() != 0) return 1;
    if (test_suite2_overlapping_buffers() != 0) return 1;
    if (test_suite3_message_lengths(hw) != 0) return 1;
    if (test_suite4_noncanonical_f251_matrix() != 0) return 1;
    if (test_suite5_exact_malloc_and_structural_tamper() != 0) return 1;
    if (test_suite6_ed25519_canonical_and_torsion() != 0) return 1;
    if (test_suite7_internal_primitives(hw) != 0) return 1;
    if (test_suite8_randomized_roundtrip(hw) != 0) return 1;

    printf("==========================================================================\n");
    printf("ALL 8 STRESS & HARDENING SUITES PASSED!\n");
    printf("==========================================================================\n");
    return 0;
}
