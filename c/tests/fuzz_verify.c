/*
 * libpolaron C99 libFuzzer & Standalone Differential Fuzzing Harness
 *
 * Strict ISO C99 (-std=c99 -Wall -Wextra -Werror -Wpedantic).
 * Compiles in two modes:
 *   1. libFuzzer target:  clang -fsanitize=fuzzer,address,undefined ... fuzz_verify.c
 *   2. Standalone runner: cc -DPOLARON_FUZZ_STANDALONE ... fuzz_verify.c
 *        Usage: ./fuzz_verify [-n <iters>] [corpus_file ...]
 *
 * Input dispatch (data[0] % 7):
 *   Mode 0: Raw polaron128f_verify (exact-size malloc; 50% F_251-canonicalized)
 *   Mode 1: Raw polaron128s_verify (exact-size malloc)
 *   Mode 2: Structured post-h_com mutation of valid 128f & 128s KAT signatures
 *   Mode 3: Raw & structured ed25519_verify (exact-size malloc)
 *   Mode 4: Hybrid-128f & Hybrid-128s verify (raw + valid-Ed25519/mutated-PQ)
 *   Mode 5: Fast round-trip differential check on 128s & Hybrid-128s
 *   Mode 6: High-speed differential fuzzing of compact_lt251, gf2_136, aes128_ctr, keccak_x4
 */

#include "polaron.h"
#include "ed25519.h"
#include "polaron_arith.h"
#include "gf2_136.h"
#include "aes128.h"
#include "keccak.h"
#include "keccak_x4.h"
#include "cpu_features.h"

#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Explicit prototype for libFuzzer entry point */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* Exact Polaron-128f / Polaron-128s layout offsets */
#define FZ_F128_PK_VPUB_OFF    32U
#define FZ_F128_PK_VPUB_LEN    56U
#define FZ_F128_SIG_DELTA0_OFF 96U
#define FZ_F128_SIG_DELTA0_LEN 56U
#define FZ_F128_SIG_DALIGN_OFF 152U
#define FZ_F128_SIG_DALIGN_LEN 1456U
#define FZ_F128_SIG_UTILDE_OFF 1608U
#define FZ_F128_SIG_UTILDE_LEN 18U
#define FZ_F128_SIG_A1_OFF     1626U
#define FZ_F128_SIG_A1_LEN     17U
#define FZ_F128_SIG_TREES_OFF  1643U

#define FZ_S128_PK_VPUB_OFF    32U
#define FZ_S128_PK_VPUB_LEN    32U
#define FZ_S128_SIG_DELTA0_OFF 96U
#define FZ_S128_SIG_DALIGN_OFF 128U
#define FZ_S128_SIG_UTILDE_OFF 1200U
#define FZ_S128_SIG_UTILDE_LEN 18U
#define FZ_S128_SIG_A1_OFF     1218U
#define FZ_S128_SIG_A1_LEN     17U
#define FZ_S128_SIG_TREES_OFF  1235U

/* =========================================================================
 * Lazy One-Time Valid Base KATs for Structured Mutation Modes
 * ========================================================================= */

typedef struct {
    int      ready;
    uint32_t hw_caps;
    uint8_t  msg[32];

    uint8_t  pk_f[POLARON128F_PK_BYTES];
    uint8_t  sk_f[POLARON128F_SK_BYTES];
    uint8_t  sig_f[POLARON128F_SIG_BYTES];

    uint8_t  pk_s[POLARON128S_PK_BYTES];
    uint8_t  sk_s[POLARON128S_SK_BYTES];
    uint8_t  sig_s[POLARON128S_SIG_BYTES];

    uint8_t  pk_hf[POLARON_HYBRID_128F_PK_BYTES];
    uint8_t  sk_hf[POLARON_HYBRID_128F_SK_BYTES];
    uint8_t  sig_hf[POLARON_HYBRID_128F_SIG_BYTES];

    uint8_t  pk_hs[POLARON_HYBRID_128S_PK_BYTES];
    uint8_t  sk_hs[POLARON_HYBRID_128S_SK_BYTES];
    uint8_t  sig_hs[POLARON_HYBRID_128S_SIG_BYTES];

    uint8_t  ed_pk[ED25519_PK_BYTES];
    uint8_t  ed_sig[ED25519_SIG_BYTES];
} fuzz_kats_t;

static fuzz_kats_t g_kats;

static void init_base_kats(void) {
    if (g_kats.ready) return;

    g_kats.hw_caps = polaron_cpu_features();

    uint8_t seed[32], opt_rand[32];
    for (size_t i = 0; i < 32U; i++) {
        seed[i]       = (uint8_t)(0x11U + i * 7U);
        opt_rand[i]   = (uint8_t)(0xA3U ^ (i * 13U));
        g_kats.msg[i] = (uint8_t)(0x40U + i);
    }

    if (polaron128f_keygen_seed(g_kats.pk_f, g_kats.sk_f, seed) != 0 ||
        polaron128f_sign_hedged(g_kats.sig_f, g_kats.msg, sizeof(g_kats.msg), g_kats.sk_f, opt_rand) != 0 ||
        polaron128f_verify(g_kats.sig_f, g_kats.msg, sizeof(g_kats.msg), g_kats.pk_f) != 0) {
        abort();
    }

    if (polaron128s_keygen_seed(g_kats.pk_s, g_kats.sk_s, seed) != 0 ||
        polaron128s_sign_hedged(g_kats.sig_s, g_kats.msg, sizeof(g_kats.msg), g_kats.sk_s, opt_rand) != 0 ||
        polaron128s_verify(g_kats.sig_s, g_kats.msg, sizeof(g_kats.msg), g_kats.pk_s) != 0) {
        abort();
    }

    if (polaron_hybrid_128f_keygen_seed(g_kats.pk_hf, g_kats.sk_hf, seed) != 0 ||
        polaron_hybrid_128f_sign_hedged(g_kats.sig_hf, g_kats.msg, sizeof(g_kats.msg), g_kats.sk_hf, opt_rand) != 0 ||
        polaron_hybrid_128f_verify(g_kats.sig_hf, g_kats.msg, sizeof(g_kats.msg), g_kats.pk_hf) != 0) {
        abort();
    }

    if (polaron_hybrid_128s_keygen_seed(g_kats.pk_hs, g_kats.sk_hs, seed) != 0 ||
        polaron_hybrid_128s_sign_hedged(g_kats.sig_hs, g_kats.msg, sizeof(g_kats.msg), g_kats.sk_hs, opt_rand) != 0 ||
        polaron_hybrid_128s_verify(g_kats.sig_hs, g_kats.msg, sizeof(g_kats.msg), g_kats.pk_hs) != 0) {
        abort();
    }

    ed25519_keygen_seed(g_kats.ed_pk, seed);
    ed25519_sign(g_kats.ed_sig, g_kats.msg, sizeof(g_kats.msg), seed, g_kats.ed_pk);
    if (ed25519_verify(g_kats.ed_sig, g_kats.msg, sizeof(g_kats.msg), g_kats.ed_pk) != 0) {
        abort();
    }

    g_kats.ready = 1;
}

/* =========================================================================
 * Input Consumption & Canonicalization Helpers
 * ========================================================================= */

static uint8_t take_u8(const uint8_t **p, size_t *rem) {
    if (*rem == 0U) return 0U;
    uint8_t v = **p;
    (*p)++;
    (*rem)--;
    return v;
}

static uint16_t take_u16(const uint8_t **p, size_t *rem) {
    uint16_t lo = (uint16_t)take_u8(p, rem);
    uint16_t hi = (uint16_t)take_u8(p, rem);
    return (uint16_t)(lo | (hi << 8));
}

static void consume_exact(uint8_t *dst, size_t dst_len, const uint8_t **p, size_t *rem) {
    size_t take = (*rem < dst_len) ? *rem : dst_len;
    if (take > 0U) {
        memcpy(dst, *p, take);
        *p   += take;
        *rem -= take;
    }
    if (take < dst_len) {
        memset(dst + take, 0, dst_len - take);
    }
}

static void canonicalize_f251_slice(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)(buf[i] % 251U);
    }
}

static void canonicalize_f128_pk_sig(uint8_t *pk, uint8_t *sig) {
    canonicalize_f251_slice(pk + FZ_F128_PK_VPUB_OFF, FZ_F128_PK_VPUB_LEN);
    canonicalize_f251_slice(sig + FZ_F128_SIG_DELTA0_OFF, FZ_F128_SIG_DELTA0_LEN);
    canonicalize_f251_slice(sig + FZ_F128_SIG_DALIGN_OFF, FZ_F128_SIG_DALIGN_LEN);
    canonicalize_f251_slice(sig + FZ_F128_SIG_UTILDE_OFF, FZ_F128_SIG_UTILDE_LEN);
    canonicalize_f251_slice(sig + FZ_F128_SIG_A1_OFF, FZ_F128_SIG_A1_LEN);
}

static uint8_t mutate_f251_nonzero(uint8_t cur, uint8_t seed_byte) {
    unsigned int add = 1U + ((unsigned int)seed_byte % 250U);
    return (uint8_t)(((unsigned int)cur + add) % 251U);
}

static uint8_t mutate_xor_nonzero(uint8_t cur, uint8_t seed_byte) {
    uint8_t m = (seed_byte == 0U) ? 1U : seed_byte;
    return (uint8_t)(cur ^ m);
}

/* Allocate exact-size msg buffer capped at max_len. When len==0, may return NULL. */
static uint8_t *alloc_msg_from_rem(const uint8_t *p, size_t rem, size_t max_len, uint8_t flag, size_t *out_len) {
    size_t len = (rem > max_len) ? max_len : rem;
    *out_len = len;
    if (len == 0U) {
        if (flag & 0x80U) return NULL;
        uint8_t *one = (uint8_t *)malloc(1U);
        if (!one) abort();
        one[0] = 0U;
        return one;
    }
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) abort();
    memcpy(buf, p, len);
    return buf;
}

/* =========================================================================
 * Mode 0: Raw polaron128f_verify (exact-size malloc + 50% F_251 canonical)
 * ========================================================================= */

static void fuzz_mode0_raw_128f(const uint8_t *p, size_t rem) {
    uint8_t flag = take_u8(&p, &rem);
    uint8_t *pk  = (uint8_t *)malloc(POLARON128F_PK_BYTES);
    uint8_t *sig = (uint8_t *)malloc(POLARON128F_SIG_BYTES);
    if (!pk || !sig) abort();

    consume_exact(pk, POLARON128F_PK_BYTES, &p, &rem);
    consume_exact(sig, POLARON128F_SIG_BYTES, &p, &rem);
    size_t msg_len = 0U;
    uint8_t *msg = alloc_msg_from_rem(p, rem, 4096U, flag, &msg_len);

    if (flag & 1U) {
        canonicalize_f128_pk_sig(pk, sig);
    }

    (void)polaron128f_verify(sig, msg, msg_len, pk);

    free(msg);
    free(sig);
    free(pk);
}

/* =========================================================================
 * Mode 1: Raw polaron128s_verify (exact-size malloc)
 * ========================================================================= */

static void fuzz_mode1_raw_128s(const uint8_t *p, size_t rem) {
    uint8_t flag = take_u8(&p, &rem);
    uint8_t *pk  = (uint8_t *)malloc(POLARON128S_PK_BYTES);
    uint8_t *sig = (uint8_t *)malloc(POLARON128S_SIG_BYTES);
    if (!pk || !sig) abort();

    consume_exact(pk, POLARON128S_PK_BYTES, &p, &rem);
    consume_exact(sig, POLARON128S_SIG_BYTES, &p, &rem);
    size_t msg_len = 0U;
    uint8_t *msg = alloc_msg_from_rem(p, rem, 4096U, flag, &msg_len);

    (void)polaron128s_verify(sig, msg, msg_len, pk);

    free(msg);
    free(sig);
    free(pk);
}

/* =========================================================================
 * Mode 2: Structured post-h_com mutation of valid 128f & 128s KAT sigs
 * ========================================================================= */

static void fuzz_mode2_structured_pq(const uint8_t *p, size_t rem) {
    uint8_t flag   = take_u8(&p, &rem);
    uint16_t idx   = take_u16(&p, &rem);
    uint8_t delta  = take_u8(&p, &rem);
    uint8_t delta2 = take_u8(&p, &rem);
    unsigned int is_128s = flag & 1U;
    unsigned int region  = (flag >> 1) & 7U;

    if (!is_128s) {
        uint8_t *pk  = (uint8_t *)malloc(POLARON128F_PK_BYTES);
        uint8_t *sig = (uint8_t *)malloc(POLARON128F_SIG_BYTES);
        if (!pk || !sig) abort();
        memcpy(pk, g_kats.pk_f, POLARON128F_PK_BYTES);
        memcpy(sig, g_kats.sig_f, POLARON128F_SIG_BYTES);

        switch (region) {
            case 0U: { /* A1_tilde (canonical -> passes h_com, hits post-h_com crystal check!) */
                size_t off = FZ_F128_SIG_A1_OFF + ((size_t)idx % FZ_F128_SIG_A1_LEN);
                sig[off] = mutate_f251_nonzero(sig[off], delta);
                break;
            }
            case 1U: { /* u_tilde (canonical -> passes h_com!) */
                size_t off = FZ_F128_SIG_UTILDE_OFF + ((size_t)idx % FZ_F128_SIG_UTILDE_LEN);
                sig[off] = mutate_f251_nonzero(sig[off], delta);
                break;
            }
            case 2U: { /* v_pub in PK (canonical or non-canonical depending on flag) */
                size_t off = FZ_F128_PK_VPUB_OFF + ((size_t)idx % FZ_F128_PK_VPUB_LEN);
                pk[off] = (flag & 0x10U) ? (uint8_t)(251U + (delta % 5U))
                                         : mutate_f251_nonzero(pk[off], delta);
                break;
            }
            case 3U: { /* Tree copath / hidden_lc */
                size_t tree_bytes = POLARON128F_SIG_BYTES - FZ_F128_SIG_TREES_OFF;
                size_t off = FZ_F128_SIG_TREES_OFF + ((size_t)idx % tree_bytes);
                sig[off] = mutate_xor_nonzero(sig[off], delta);
                break;
            }
            case 4U: { /* delta_0 */
                size_t off = FZ_F128_SIG_DELTA0_OFF + ((size_t)idx % FZ_F128_SIG_DELTA0_LEN);
                sig[off] = mutate_f251_nonzero(sig[off], delta);
                break;
            }
            case 5U: { /* deltas_align */
                size_t off = FZ_F128_SIG_DALIGN_OFF + ((size_t)idx % FZ_F128_SIG_DALIGN_LEN);
                sig[off] = mutate_f251_nonzero(sig[off], delta);
                break;
            }
            case 6U: { /* Both A1_tilde & u_tilde simultaneously (post-h_com!) */
                size_t o1 = FZ_F128_SIG_A1_OFF + ((size_t)idx % FZ_F128_SIG_A1_LEN);
                size_t o2 = FZ_F128_SIG_UTILDE_OFF + ((size_t)delta2 % FZ_F128_SIG_UTILDE_LEN);
                sig[o1] = mutate_f251_nonzero(sig[o1], delta);
                sig[o2] = mutate_f251_nonzero(sig[o2], delta2);
                break;
            }
            default: { /* h_eval / h_com / sig_salt */
                size_t off = (size_t)idx % 96U;
                sig[off] = mutate_xor_nonzero(sig[off], delta);
                break;
            }
        }

        if (memcmp(sig, g_kats.sig_f, POLARON128F_SIG_BYTES) == 0 &&
            memcmp(pk, g_kats.pk_f, POLARON128F_PK_BYTES) == 0) {
            sig[FZ_F128_SIG_A1_OFF] = mutate_f251_nonzero(sig[FZ_F128_SIG_A1_OFF], 1U);
        }
        if (polaron128f_verify(sig, g_kats.msg, sizeof(g_kats.msg), pk) != -1) {
            abort();
        }
        free(sig);
        free(pk);
    } else {
        uint8_t *pk  = (uint8_t *)malloc(POLARON128S_PK_BYTES);
        uint8_t *sig = (uint8_t *)malloc(POLARON128S_SIG_BYTES);
        if (!pk || !sig) abort();
        memcpy(pk, g_kats.pk_s, POLARON128S_PK_BYTES);
        memcpy(sig, g_kats.sig_s, POLARON128S_SIG_BYTES);

        switch (region) {
            case 0U: { /* A1_tilde (post-h_com!) */
                size_t off = FZ_S128_SIG_A1_OFF + ((size_t)idx % FZ_S128_SIG_A1_LEN);
                sig[off] = mutate_xor_nonzero(sig[off], delta);
                break;
            }
            case 1U: { /* u_tilde (post-h_com!) */
                size_t off = FZ_S128_SIG_UTILDE_OFF + ((size_t)idx % FZ_S128_SIG_UTILDE_LEN);
                sig[off] = mutate_xor_nonzero(sig[off], delta);
                break;
            }
            case 2U: { /* v_pub in PK */
                size_t off = FZ_S128_PK_VPUB_OFF + ((size_t)idx % FZ_S128_PK_VPUB_LEN);
                pk[off] = mutate_xor_nonzero(pk[off], delta);
                break;
            }
            case 3U: { /* Tree copath / hidden_lc */
                size_t tree_bytes = POLARON128S_SIG_BYTES - FZ_S128_SIG_TREES_OFF;
                size_t off = FZ_S128_SIG_TREES_OFF + ((size_t)idx % tree_bytes);
                sig[off] = mutate_xor_nonzero(sig[off], delta);
                break;
            }
            case 4U: { /* delta_0 / deltas_align */
                size_t off = FZ_S128_SIG_DELTA0_OFF + ((size_t)idx % (FZ_S128_SIG_UTILDE_OFF - FZ_S128_SIG_DELTA0_OFF));
                sig[off] = mutate_xor_nonzero(sig[off], delta);
                break;
            }
            case 5U: { /* Both A1_tilde & u_tilde simultaneously (post-h_com!) */
                size_t o1 = FZ_S128_SIG_A1_OFF + ((size_t)idx % FZ_S128_SIG_A1_LEN);
                size_t o2 = FZ_S128_SIG_UTILDE_OFF + ((size_t)delta2 % FZ_S128_SIG_UTILDE_LEN);
                sig[o1] = mutate_xor_nonzero(sig[o1], delta);
                sig[o2] = mutate_xor_nonzero(sig[o2], delta2);
                break;
            }
            case 6U: { /* crystal_seed in PK */
                size_t off = (size_t)idx % 32U;
                pk[off] = mutate_xor_nonzero(pk[off], delta);
                break;
            }
            default: { /* sig_salt / h_com / h_eval */
                size_t off = (size_t)idx % 96U;
                sig[off] = mutate_xor_nonzero(sig[off], delta);
                break;
            }
        }

        if (memcmp(sig, g_kats.sig_s, POLARON128S_SIG_BYTES) == 0 &&
            memcmp(pk, g_kats.pk_s, POLARON128S_PK_BYTES) == 0) {
            sig[FZ_S128_SIG_A1_OFF] ^= 0x01U;
        }
        if (polaron128s_verify(sig, g_kats.msg, sizeof(g_kats.msg), pk) != -1) {
            abort();
        }
        free(sig);
        free(pk);
    }
}

/* =========================================================================
 * Mode 3: Raw & structured ed25519_verify (exact-size malloc)
 * ========================================================================= */

static void fuzz_mode3_ed25519(const uint8_t *p, size_t rem) {
    uint8_t flag = take_u8(&p, &rem);
    uint8_t *pk  = (uint8_t *)malloc(ED25519_PK_BYTES);
    uint8_t *sig = (uint8_t *)malloc(ED25519_SIG_BYTES);
    if (!pk || !sig) abort();

    if ((flag & 3U) == 0U) {
        /* Structured mutation of valid Ed25519 KAT */
        uint8_t idx   = take_u8(&p, &rem);
        uint8_t delta = take_u8(&p, &rem);
        memcpy(pk, g_kats.ed_pk, ED25519_PK_BYTES);
        memcpy(sig, g_kats.ed_sig, ED25519_SIG_BYTES);
        if (flag & 4U) {
            pk[idx % ED25519_PK_BYTES] = mutate_xor_nonzero(pk[idx % ED25519_PK_BYTES], delta);
        } else {
            sig[idx % ED25519_SIG_BYTES] = mutate_xor_nonzero(sig[idx % ED25519_SIG_BYTES], delta);
        }
        if (ed25519_verify(sig, g_kats.msg, sizeof(g_kats.msg), pk) != -1) {
            abort();
        }
    } else {
        consume_exact(pk, ED25519_PK_BYTES, &p, &rem);
        consume_exact(sig, ED25519_SIG_BYTES, &p, &rem);
        size_t msg_len = 0U;
        uint8_t *msg = alloc_msg_from_rem(p, rem, 4096U, flag, &msg_len);
        (void)ed25519_verify(sig, msg, msg_len, pk);
        free(msg);
    }

    free(sig);
    free(pk);
}

/* =========================================================================
 * Mode 4: Hybrid-128f & Hybrid-128s verify (raw + valid-Ed25519/mutated-PQ)
 * ========================================================================= */

static void fuzz_mode4_hybrid(const uint8_t *p, size_t rem) {
    uint8_t flag = take_u8(&p, &rem);
    unsigned int is_128s = flag & 1U;
    unsigned int is_raw  = (flag >> 1) & 1U;

    if (!is_128s) {
        uint8_t *pk  = (uint8_t *)malloc(POLARON_HYBRID_128F_PK_BYTES);
        uint8_t *sig = (uint8_t *)malloc(POLARON_HYBRID_128F_SIG_BYTES);
        if (!pk || !sig) abort();

        if (is_raw) {
            consume_exact(pk, POLARON_HYBRID_128F_PK_BYTES, &p, &rem);
            consume_exact(sig, POLARON_HYBRID_128F_SIG_BYTES, &p, &rem);
            size_t msg_len = 0U;
            uint8_t *msg = alloc_msg_from_rem(p, rem, 4096U, flag, &msg_len);
            if (flag & 4U) {
                canonicalize_f128_pk_sig(pk + ED25519_PK_BYTES, sig + ED25519_SIG_BYTES);
            }
            (void)polaron_hybrid_128f_verify(sig, msg, msg_len, pk);
            free(msg);
        } else {
            /* Valid Ed25519 half + mutated Polaron-128f half (guarantees entry into polaron128f_verify!) */
            uint16_t idx  = take_u16(&p, &rem);
            uint8_t delta = take_u8(&p, &rem);
            memcpy(pk, g_kats.pk_hf, POLARON_HYBRID_128F_PK_BYTES);
            memcpy(sig, g_kats.sig_hf, POLARON_HYBRID_128F_SIG_BYTES);

            size_t pq_off;
            if (flag & 4U) {
                pq_off = FZ_F128_SIG_A1_OFF + ((size_t)idx % FZ_F128_SIG_A1_LEN);
                sig[ED25519_SIG_BYTES + pq_off] = mutate_f251_nonzero(sig[ED25519_SIG_BYTES + pq_off], delta);
            } else {
                pq_off = (size_t)idx % POLARON128F_SIG_BYTES;
                sig[ED25519_SIG_BYTES + pq_off] = mutate_xor_nonzero(sig[ED25519_SIG_BYTES + pq_off], delta);
            }
            if (polaron_hybrid_128f_verify(sig, g_kats.msg, sizeof(g_kats.msg), pk) != -1) {
                abort();
            }
        }
        free(sig);
        free(pk);
    } else {
        uint8_t *pk  = (uint8_t *)malloc(POLARON_HYBRID_128S_PK_BYTES);
        uint8_t *sig = (uint8_t *)malloc(POLARON_HYBRID_128S_SIG_BYTES);
        if (!pk || !sig) abort();

        if (is_raw) {
            consume_exact(pk, POLARON_HYBRID_128S_PK_BYTES, &p, &rem);
            consume_exact(sig, POLARON_HYBRID_128S_SIG_BYTES, &p, &rem);
            size_t msg_len = 0U;
            uint8_t *msg = alloc_msg_from_rem(p, rem, 4096U, flag, &msg_len);
            (void)polaron_hybrid_128s_verify(sig, msg, msg_len, pk);
            free(msg);
        } else {
            /* Valid Ed25519 half + mutated Polaron-128s half */
            uint16_t idx  = take_u16(&p, &rem);
            uint8_t delta = take_u8(&p, &rem);
            memcpy(pk, g_kats.pk_hs, POLARON_HYBRID_128S_PK_BYTES);
            memcpy(sig, g_kats.sig_hs, POLARON_HYBRID_128S_SIG_BYTES);

            size_t pq_off = (flag & 4U)
                ? (FZ_S128_SIG_A1_OFF + ((size_t)idx % FZ_S128_SIG_A1_LEN))
                : ((size_t)idx % POLARON128S_SIG_BYTES);
            sig[ED25519_SIG_BYTES + pq_off] = mutate_xor_nonzero(sig[ED25519_SIG_BYTES + pq_off], delta);

            if (polaron_hybrid_128s_verify(sig, g_kats.msg, sizeof(g_kats.msg), pk) != -1) {
                abort();
            }
        }
        free(sig);
        free(pk);
    }
}

/* =========================================================================
 * Mode 5: Fast round-trip differential check on 128s & Hybrid-128s
 * ========================================================================= */

static void fuzz_mode5_roundtrip_128s(const uint8_t *p, size_t rem) {
    uint8_t flag      = take_u8(&p, &rem);
    uint16_t flip_idx = take_u16(&p, &rem);
    uint8_t flip_bit  = (uint8_t)(1U << (take_u8(&p, &rem) & 7U));

    uint8_t *seed     = (uint8_t *)malloc(32U);
    uint8_t *opt_rand = (uint8_t *)malloc(32U);
    if (!seed || !opt_rand) abort();
    consume_exact(seed, 32U, &p, &rem);
    consume_exact(opt_rand, 32U, &p, &rem);

    size_t msg_len = 0U;
    uint8_t *msg = alloc_msg_from_rem(p, rem, 256U, flag, &msg_len);

    if (flag & 1U) {
        uint8_t *pk  = (uint8_t *)malloc(POLARON_HYBRID_128S_PK_BYTES);
        uint8_t *sk  = (uint8_t *)malloc(POLARON_HYBRID_128S_SK_BYTES);
        uint8_t *sig = (uint8_t *)malloc(POLARON_HYBRID_128S_SIG_BYTES);
        if (!pk || !sk || !sig) abort();

        if (polaron_hybrid_128s_keygen_seed(pk, sk, seed) != 0 ||
            polaron_hybrid_128s_sign_hedged(sig, msg, msg_len, sk, opt_rand) != 0 ||
            polaron_hybrid_128s_verify(sig, msg, msg_len, pk) != 0) {
            abort();
        }
        sig[(size_t)flip_idx % POLARON_HYBRID_128S_SIG_BYTES] ^= flip_bit;
        if (polaron_hybrid_128s_verify(sig, msg, msg_len, pk) != -1) {
            abort();
        }
        free(sig); free(sk); free(pk);
    } else {
        uint8_t *pk  = (uint8_t *)malloc(POLARON128S_PK_BYTES);
        uint8_t *sk  = (uint8_t *)malloc(POLARON128S_SK_BYTES);
        uint8_t *sig = (uint8_t *)malloc(POLARON128S_SIG_BYTES);
        if (!pk || !sk || !sig) abort();

        if (polaron128s_keygen_seed(pk, sk, seed) != 0 ||
            polaron128s_sign_hedged(sig, msg, msg_len, sk, opt_rand) != 0 ||
            polaron128s_verify(sig, msg, msg_len, pk) != 0) {
            abort();
        }
        sig[(size_t)flip_idx % POLARON128S_SIG_BYTES] ^= flip_bit;
        if (polaron128s_verify(sig, msg, msg_len, pk) != -1) {
            abort();
        }
        free(sig); free(sk); free(pk);
    }

    free(msg);
    free(opt_rand);
    free(seed);
}

/* =========================================================================
 * Mode 6: High-speed differential fuzzing of internal primitives
 *   sub 0: polaron_compact_lt251_136 (naive scalar == portable == AVX2)
 *   sub 1: gf2_136_mul / sq / mul_batch / inner_prod (portable == PCLMULQDQ + axioms)
 *   sub 2: aes128_ctr_prg (portable == AES-NI == block-by-block ECB)
 *   sub 3: keccak_x4 (4-way AVX2 == 4-way portable == 4x scalar FIPS-202)
 * ========================================================================= */

static int fuzz_gf136_eq(gf2_136 a, gf2_136 b) {
    return (a.lo == b.lo) && (a.mid == b.mid) && (a.hi == b.hi) && ((a.hi >> 8) == 0ULL);
}

static uint64_t fuzz_load64_le(const uint8_t b[8]) {
    return ((uint64_t)b[0])       | ((uint64_t)b[1] << 8)  |
           ((uint64_t)b[2] << 16) | ((uint64_t)b[3] << 24) |
           ((uint64_t)b[4] << 32) | ((uint64_t)b[5] << 40) |
           ((uint64_t)b[6] << 48) | ((uint64_t)b[7] << 56);
}

static void fuzz_mode6_primitives(const uint8_t *p, size_t rem) {
    uint8_t flag = take_u8(&p, &rem);
    unsigned int sub = flag & 3U;
    uint32_t hw = g_kats.hw_caps;

    if (sub == 0U) {
        /* polaron_compact_lt251_136 differential fuzz */
        static const size_t interesting_counts[6] = { 1U, 56U, 72U, 73U, 91U, 136U };
        uint8_t csel = take_u8(&p, &rem);
        uint8_t thresh = take_u8(&p, &rem);
        size_t count = (flag & 4U)
            ? interesting_counts[csel % 6U]
            : (1U + ((size_t)csel % 136U));

        uint8_t in[136];
        consume_exact(in, sizeof(in), &p, &rem);
        if (flag & 8U) {
            /* Inject higher rejection density to hit rej in [64..136] */
            for (size_t i = 0; i < 136U; i++) {
                if (in[i] < thresh) {
                    in[i] = (uint8_t)(251U + (in[i] % 5U));
                }
            }
        }

        uint8_t ref_out[136], port_out[136], simd_out[136];
        size_t ref_valid = 0U;
        for (size_t i = 0; i < 136U; i++) {
            if (in[i] < 251U) {
                if (ref_valid < count) ref_out[ref_valid] = in[i];
                ref_valid++;
            }
        }
        size_t ncheck = (ref_valid < count) ? ref_valid : count;

        polaron_cpu_set_override(0U, 1);
        size_t p_valid = polaron_compact_lt251_136(port_out, count, in);
        polaron_cpu_set_override(0U, 0);
        if (p_valid != ref_valid || (ncheck > 0U && memcmp(port_out, ref_out, ncheck) != 0)) {
            abort();
        }

        if (hw & POLARON_CPU_AVX2) {
            polaron_cpu_set_override(hw, 1);
            size_t s_valid = polaron_compact_lt251_136(simd_out, count, in);
            polaron_cpu_set_override(0U, 0);
            if (s_valid != ref_valid || (ncheck > 0U && memcmp(simd_out, ref_out, ncheck) != 0)) {
                abort();
            }
        }
    } else if (sub == 1U) {
        /* gf2_136_mul / sq / mul_batch / inner_prod differential fuzz */
        size_t n = (size_t)(take_u8(&p, &rem) % 17U); /* 0..16 */
        gf2_136 a[16], b[16], bp[16], bh[16];
        uint8_t raw[17];

        for (size_t i = 0; i < n; i++) {
            consume_exact(raw, 17U, &p, &rem);
            a[i] = gf2_136_from_bytes(raw);
            consume_exact(raw, 17U, &p, &rem);
            b[i] = gf2_136_from_bytes(raw);
            if (flag & 4U) {
                a[i].hi |= (fuzz_load64_le(raw) & 0xFFFFFFFFFFFFFF00ULL);
                b[i].hi |= 0xA5A5A5A5A5A5A500ULL;
            }
        }

        polaron_cpu_set_override(0U, 1);
        gf2_136_mul_batch(bp, a, b, n);
        gf2_136 ip_p = gf2_136_inner_prod(a, b, n);

        gf2_136 ip_sum = { 0ULL, 0ULL, 0ULL };
        for (size_t i = 0; i < n; i++) {
            gf2_136 m_ab = gf2_136_mul(a[i], b[i]);
            gf2_136 m_ba = gf2_136_mul(b[i], a[i]);
            gf2_136 sq_a = gf2_136_sq(a[i]);
            gf2_136 m_aa = gf2_136_mul(a[i], a[i]);
            if (!fuzz_gf136_eq(bp[i], m_ab) || !fuzz_gf136_eq(m_ab, m_ba) || !fuzz_gf136_eq(sq_a, m_aa)) {
                polaron_cpu_set_override(0U, 0);
                abort();
            }
            ip_sum = gf2_136_add(ip_sum, bp[i]);
        }
        if (!fuzz_gf136_eq(ip_p, ip_sum)) {
            polaron_cpu_set_override(0U, 0);
            abort();
        }

        if (hw & POLARON_CPU_PCLMUL) {
            polaron_cpu_set_override(hw, 1);
            gf2_136_mul_batch(bh, a, b, n);
            gf2_136 ip_h = gf2_136_inner_prod(a, b, n);
            if (!fuzz_gf136_eq(ip_p, ip_h)) {
                polaron_cpu_set_override(0U, 0);
                abort();
            }
            for (size_t i = 0; i < n; i++) {
                gf2_136 m_h  = gf2_136_mul(a[i], b[i]);
                gf2_136 sq_h = gf2_136_sq(a[i]);
                gf2_136 m_aa = gf2_136_mul(a[i], a[i]);
                if (!fuzz_gf136_eq(bp[i], bh[i]) || !fuzz_gf136_eq(bp[i], m_h) || !fuzz_gf136_eq(sq_h, m_aa)) {
                    polaron_cpu_set_override(0U, 0);
                    abort();
                }
            }
        }
        polaron_cpu_set_override(0U, 0);
    } else if (sub == 2U) {
        /* aes128_ctr_prg differential fuzz */
        uint8_t key[16], iv[16];
        size_t out_len = (size_t)(take_u8(&p, &rem) % 193U); /* 0..192 */
        consume_exact(key, 16U, &p, &rem);
        consume_exact(iv, 16U, &p, &rem);

        uint8_t out_port[192], out_hw[192], out_ref[192];
        aes128_ctx ctx_p, ctx_h;

        polaron_cpu_set_override(0U, 1);
        aes128_init(&ctx_p, key);
        aes128_ctr_prg(&ctx_p, iv, out_port, out_len);

        /* Cross-check against single-block ECB with 32-bit LE counter increment */
        uint32_t ctr = ((uint32_t)iv[0])       | ((uint32_t)iv[1] << 8) |
                       ((uint32_t)iv[2] << 16) | ((uint32_t)iv[3] << 24);
        size_t full_blks = (out_len + 15U) / 16U;
        for (size_t b = 0; b < full_blks; b++) {
            uint8_t cblk[16], eblk[16];
            memcpy(cblk, iv, 16U);
            uint32_t w = ctr + (uint32_t)b;
            cblk[0] = (uint8_t)(w);
            cblk[1] = (uint8_t)(w >> 8);
            cblk[2] = (uint8_t)(w >> 16);
            cblk[3] = (uint8_t)(w >> 24);
            aes128_ecb_encrypt(&ctx_p, eblk, cblk);
            size_t copy_n = out_len - b * 16U;
            if (copy_n > 16U) copy_n = 16U;
            memcpy(out_ref + b * 16U, eblk, copy_n);
        }
        if (out_len > 0U && memcmp(out_port, out_ref, out_len) != 0) {
            polaron_cpu_set_override(0U, 0);
            abort();
        }

        if (hw & POLARON_CPU_AES) {
            polaron_cpu_set_override(hw, 1);
            aes128_init(&ctx_h, key);
            aes128_ctr_prg(&ctx_h, iv, out_hw, out_len);
            if (memcmp(&ctx_p, &ctx_h, sizeof(aes128_ctx)) != 0 ||
                (out_len > 0U && memcmp(out_port, out_hw, out_len) != 0)) {
                polaron_cpu_set_override(0U, 0);
                abort();
            }
        }
        polaron_cpu_set_override(0U, 0);
    } else {
        /* keccak_x4 differential fuzz (4-way AVX2 == 4-way portable == scalar FIPS-202) */
        size_t pre_len  = (size_t)(take_u8(&p, &rem) % 65U);  /* 0..64 */
        size_t lane_len = (size_t)(take_u16(&p, &rem) % 280U); /* 0..279 */
        size_t sq_len   = 1U + ((size_t)take_u8(&p, &rem) % 180U); /* 1..180 */

        uint8_t prefix[64];
        uint8_t lanes[4][280];
        consume_exact(prefix, pre_len, &p, &rem);
        for (size_t k = 0; k < 4U; k++) {
            consume_exact(lanes[k], lane_len, &p, &rem);
        }

        uint8_t ref_sha3[4][32], ref_shake[4][180];
        for (size_t k = 0; k < 4U; k++) {
            keccak_ctx sctx;
            sha3_256_init(&sctx);
            if (pre_len)  sha3_256_absorb(&sctx, prefix, pre_len);
            if (lane_len) sha3_256_absorb(&sctx, lanes[k], lane_len);
            sha3_256_final(ref_sha3[k], &sctx);

            shake256_init(&sctx);
            if (pre_len)  shake256_absorb(&sctx, prefix, pre_len);
            if (lane_len) shake256_absorb(&sctx, lanes[k], lane_len);
            shake256_finalize(&sctx);
            shake256_squeeze(ref_shake[k], sq_len, &sctx);
        }

        for (int pass = 0; pass < 2; pass++) {
            if (pass == 1 && !(hw & POLARON_CPU_AVX2)) continue;
            polaron_cpu_set_override(pass == 0 ? 0U : hw, 1);

            uint8_t got_sha3[4][32], got_shake[4][180];
            keccak_x4_ctx ctx4;

            sha3_256_x4_init(&ctx4);
            if (pre_len)  sha3_256_x4_absorb_same(&ctx4, prefix, pre_len);
            if (lane_len) sha3_256_x4_absorb(&ctx4, lanes[0], lanes[1], lanes[2], lanes[3], lane_len);
            sha3_256_x4_final(got_sha3[0], got_sha3[1], got_sha3[2], got_sha3[3], &ctx4);

            shake256_x4_init(&ctx4);
            if (pre_len)  shake256_x4_absorb_same(&ctx4, prefix, pre_len);
            if (lane_len) shake256_x4_absorb(&ctx4, lanes[0], lanes[1], lanes[2], lanes[3], lane_len);
            shake256_x4_finalize(&ctx4);
            shake256_x4_squeeze(got_shake[0], got_shake[1], got_shake[2], got_shake[3], sq_len, &ctx4);

            for (size_t k = 0; k < 4U; k++) {
                if (memcmp(got_sha3[k], ref_sha3[k], 32U) != 0 ||
                    memcmp(got_shake[k], ref_shake[k], sq_len) != 0) {
                    polaron_cpu_set_override(0U, 0);
                    abort();
                }
            }
        }
        polaron_cpu_set_override(0U, 0);
    }
}

/* =========================================================================
 * libFuzzer Entry Point
 * ========================================================================= */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0U) {
        return 0;
    }

    init_base_kats();

    unsigned int mode = (unsigned int)(data[0] % 7U);
    const uint8_t *p = data + 1U;
    size_t rem = size - 1U;

    switch (mode) {
        case 0U: fuzz_mode0_raw_128f(p, rem);       break;
        case 1U: fuzz_mode1_raw_128s(p, rem);       break;
        case 2U: fuzz_mode2_structured_pq(p, rem);  break;
        case 3U: fuzz_mode3_ed25519(p, rem);        break;
        case 4U: fuzz_mode4_hybrid(p, rem);         break;
        case 5U: fuzz_mode5_roundtrip_128s(p, rem); break;
        case 6U: fuzz_mode6_primitives(p, rem);     break;
        default: break;
    }
    return 0;
}

/* =========================================================================
 * Standalone Deterministic Corpus + PRNG Runner (-DPOLARON_FUZZ_STANDALONE)
 * ========================================================================= */

#ifdef POLARON_FUZZ_STANDALONE

static uint64_t g_fuzz_rng = 0xD1B54A32D192ED03ULL;

static uint64_t fuzz_rng_next(void) {
    uint64_t x = g_fuzz_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_fuzz_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static int replay_corpus_file(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open corpus file: %s\n", path);
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    long fsize = ftell(fp);
    if (fsize < 0) {
        fclose(fp);
        return -1;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return -1;
    }

    size_t sz = (size_t)fsize;
    uint8_t *buf = (sz > 0U) ? (uint8_t *)malloc(sz) : (uint8_t *)calloc(1U, 1U);
    if (!buf) {
        fclose(fp);
        return -1;
    }
    size_t got = (sz > 0U) ? fread(buf, 1U, sz, fp) : 0U;
    fclose(fp);

    LLVMFuzzerTestOneInput(buf, got);
    free(buf);
    return 0;
}

int main(int argc, char **argv) {
    unsigned long iters = 1000UL;
    unsigned long replayed = 0UL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-n") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Usage: %s [-n <iters>] [corpus_file ...]\n", argv[0]);
                return 1;
            }
            iters = strtoul(argv[++i], NULL, 10);
        } else if (strncmp(argv[i], "-n", 2U) == 0 && argv[i][2] != '\0') {
            iters = strtoul(argv[i] + 2, NULL, 10);
        } else {
            if (replay_corpus_file(argv[i]) != 0) {
                return 1;
            }
            replayed++;
        }
    }

    uint8_t *buf = (uint8_t *)calloc(4608U, 1U);
    if (!buf) {
        fprintf(stderr, "ERROR: calloc failed\n");
        return 1;
    }

    unsigned long mode_hits[7] = { 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL };

    /* Exercise edge sizes (NULL, 0, and 1 byte) once up front */
    LLVMFuzzerTestOneInput(NULL, 0U);
    LLVMFuzzerTestOneInput(buf, 0U);
    buf[0] = 0U;
    LLVMFuzzerTestOneInput(buf, 1U);

    for (unsigned long it = 0UL; it < iters; it++) {
        unsigned int mode = (unsigned int)(it % 7UL);
        size_t len;
        if ((it % 11UL) == 0UL) {
            /* Short/boundary input sizes (2..31 B) */
            len = 2U + (size_t)(fuzz_rng_next() % 30ULL);
        } else if (mode == 0U || mode == 1U || mode == 4U) {
            /* Full-size inputs covering PK + Sig + msg */
            len = 4500U + (size_t)(fuzz_rng_next() % 109ULL);
        } else if (mode == 6U) {
            len = 64U + (size_t)(fuzz_rng_next() % 1200ULL);
        } else {
            len = 16U + (size_t)(fuzz_rng_next() % 320ULL);
        }

        buf[0] = (uint8_t)mode;
        for (size_t k = 1U; k < len; k++) {
            buf[k] = (uint8_t)(fuzz_rng_next() >> 56);
        }

        LLVMFuzzerTestOneInput(buf, len);
        mode_hits[mode]++;
    }

    free(buf);

    printf("==========================================================================\n");
    printf("libpolaron Standalone Fuzz Harness PASSED\n");
    printf("  Corpus files replayed: %lu\n", replayed);
    printf("  PRNG iterations:       %lu (seed=0x%016" PRIx64 ")\n", iters, (uint64_t)0xD1B54A32D192ED03ULL);
    printf("  Mode hits: [0:raw128f=%lu 1:raw128s=%lu 2:struct=%lu 3:ed25519=%lu "
           "4:hybrid=%lu 5:rt128s=%lu 6:prims=%lu]\n",
           mode_hits[0], mode_hits[1], mode_hits[2], mode_hits[3],
           mode_hits[4], mode_hits[5], mode_hits[6]);
    printf("==========================================================================\n");
    return 0;
}

#endif /* POLARON_FUZZ_STANDALONE */
