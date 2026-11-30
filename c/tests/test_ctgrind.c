/*
 * libpolaron Valgrind ctgrind Constant-Time Taint Verification Suite.
 *
 * Marks all secret keys, seeds, and hedging randomness as UNDEFINED via
 * Valgrind Memcheck (`POLARON_CT_SECRET`) so ANY secret-dependent branch,
 * conditional jump, or secret-dependent memory address triggers an immediate
 * Valgrind error and non-zero exit code.
 *
 * Tests BOTH runtime-dispatched x86_64 SIMD (AVX2/AES-NI/PCLMULQDQ) AND
 * forced portable C99 fallback paths across:
 *   1. Cryptographic primitives (SHA-512, Keccak, Keccak-x4, AES-128,
 *      GF(2^136), F_251 dot/acc/oblivious compaction, RFC 8032 Ed25519)
 *   2. Polaron-128s KeyGen (zero declassifications) & Sign
 *   3. Polaron-128f KeyGen & Sign (with constant-time oblivious compaction)
 *   4. Hybrid Composites: Ed25519 + Polaron-128s & Ed25519 + Polaron-128f
 *
 * Build & run via: `make -C c test-ctgrind`
 */

#include "polaron.h"
#include "ct_verify.h"
#include "cpu_features.h"
#include "keccak.h"
#include "keccak_x4.h"
#include "polaron_arith.h"
#include "aes128.h"
#include "gf2_136.h"
#include "sha512.h"
#include "ed25519.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef POLARON_CTGRIND
#error "test_ctgrind.c MUST be compiled with -DPOLARON_CTGRIND"
#endif

static void fill_pattern(uint8_t *buf, size_t len, uint8_t seed) {
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)(seed * 37U + i * 13U + 7U);
    }
}

static int run_primitive_suite(const char *mode_label) {
    /* 1. SHA-512 (zero declassifications) */
    {
        uint8_t secret_msg[140], digest[64];
        fill_pattern(secret_msg, sizeof(secret_msg), 1);
        POLARON_CT_SECRET(secret_msg, sizeof(secret_msg));
        sha512_once(digest, secret_msg, sizeof(secret_msg));
        POLARON_CT_DECLASSIFY(digest, sizeof(digest));
    }

    /* 2. FIPS-202 Keccak 1-way & 4-way (zero declassifications) */
    {
        uint8_t in[4][150], out[4][64];
        for (int k = 0; k < 4; k++) {
            fill_pattern(in[k], sizeof(in[k]), (uint8_t)(10 + k));
            POLARON_CT_SECRET(in[k], sizeof(in[k]));
        }
        sha3_256_once(out[0], in[0], sizeof(in[0]));
        shake256_once(out[1], 64, in[1], sizeof(in[1]));

        keccak_x4_ctx ctx4;
        shake256_x4_init(&ctx4);
        shake256_x4_absorb(&ctx4, in[0], in[1], in[2], in[3], sizeof(in[0]));
        shake256_x4_finalize(&ctx4);
        shake256_x4_squeeze(out[0], out[1], out[2], out[3], 64, &ctx4);
        POLARON_CT_DECLASSIFY(out, sizeof(out));
    }

    /* 3. AES-128 key schedule, ECB 1x/4x, CTR PRG (tainted key + plaintext) */
    {
        uint8_t key[16], iv[16], pt[64], ct[64], ctr_out[80];
        fill_pattern(key, sizeof(key), 21);
        fill_pattern(iv, sizeof(iv), 22);
        fill_pattern(pt, sizeof(pt), 23);
        POLARON_CT_SECRET(key, sizeof(key));
        POLARON_CT_SECRET(iv, sizeof(iv));
        POLARON_CT_SECRET(pt, sizeof(pt));

        aes128_ctx ctx;
        aes128_init(&ctx, key);
        aes128_ecb_encrypt(&ctx, ct, pt);
        aes128_ecb_encrypt_x4(&ctx, ct, pt);
        aes128_ctr_prg(&ctx, iv, ctr_out, sizeof(ctr_out));
        polaron_zeroize(&ctx, sizeof(ctx));
        POLARON_CT_DECLASSIFY(ct, sizeof(ct));
        POLARON_CT_DECLASSIFY(ctr_out, sizeof(ctr_out));
    }

    /* 4. GF(2^136) mul & inner_prod (tainted operands) */
    {
        uint8_t a_raw[8][17], b_raw[8][17], res_raw[17];
        gf2_136 a[8], b[8];
        for (int i = 0; i < 8; i++) {
            fill_pattern(a_raw[i], 17, (uint8_t)(30 + i));
            fill_pattern(b_raw[i], 17, (uint8_t)(40 + i));
            POLARON_CT_SECRET(a_raw[i], 17);
            POLARON_CT_SECRET(b_raw[i], 17);
            a[i] = gf2_136_from_bytes(a_raw[i]);
            b[i] = gf2_136_from_bytes(b_raw[i]);
        }
        gf2_136 prod = gf2_136_mul(a[0], b[0]);
        gf2_136 dot  = gf2_136_inner_prod(a, b, 8);
        gf2_136_to_bytes(res_raw, gf2_136_add(prod, dot));
        POLARON_CT_DECLASSIFY(res_raw, sizeof(res_raw));
    }

    /* 5. F_251 dot_u8, dot_u8_x4, leaf_acc_sign, compact_lt251_136 (tainted inputs) */
    {
        uint8_t a[136], b[4][136], compacted[91];
        uint32_t dot4[4], u_acc[91] = {0}, v_acc[91] = {0};
        fill_pattern(a, sizeof(a), 50);
        for (size_t i = 0; i < 136; i++) a[i] %= 251U;
        for (int k = 0; k < 4; k++) {
            fill_pattern(b[k], sizeof(b[k]), (uint8_t)(55 + k));
            for (size_t i = 0; i < 136; i++) b[k][i] %= 251U;
            POLARON_CT_SECRET(b[k], sizeof(b[k]));
        }
        POLARON_CT_SECRET(a, sizeof(a));

        uint32_t d1 = polaron_dot_u8(a, b[0], 136);
        polaron_dot_u8_x4(dot4, a, b[0], b[1], b[2], b[3], 136);
        polaron_leaf_acc_sign(u_acc, v_acc, b[0], 123U, 91);

        uint8_t raw_xof[136];
        fill_pattern(raw_xof, sizeof(raw_xof), 77);
        /* Inject several >= 251 bytes to exercise rejection paths obliviously */
        raw_xof[0] = 255; raw_xof[5] = 251; raw_xof[17] = 254;
        raw_xof[63] = 252; raw_xof[128] = 253; raw_xof[135] = 255;
        POLARON_CT_SECRET(raw_xof, sizeof(raw_xof));
        size_t n_ok = polaron_compact_lt251_136(compacted, 91, raw_xof);
        POLARON_CT_DECLASSIFY(&n_ok, sizeof(n_ok));
        POLARON_CT_DECLASSIFY(&d1, sizeof(d1));
        POLARON_CT_DECLASSIFY(dot4, sizeof(dot4));
        POLARON_CT_DECLASSIFY(compacted, sizeof(compacted));
        if (n_ok < 91U) {
            fprintf(stderr, "FAIL: polaron_compact_lt251_136 count unexpected\n");
            return -1;
        }
    }

    /* 6. RFC 8032 Ed25519 KeyGen & Sign (ZERO declassifications!) */
    {
        uint8_t sk_seed[32], pk[32], sig[64];
        const uint8_t msg[] = "ctgrind Ed25519 constant-time check";
        fill_pattern(sk_seed, sizeof(sk_seed), 91);
        POLARON_CT_SECRET(sk_seed, sizeof(sk_seed));

        ed25519_keygen_seed(pk, sk_seed);
        ed25519_sign(sig, msg, sizeof(msg) - 1, sk_seed, pk);

        POLARON_CT_DECLASSIFY(pk, sizeof(pk));
        POLARON_CT_DECLASSIFY(sig, sizeof(sig));
        if (ed25519_verify(sig, msg, sizeof(msg) - 1, pk) != 0) {
            fprintf(stderr, "FAIL: ctgrind Ed25519 verify failed!\n");
            return -1;
        }
    }

    printf("  [PASS] Primitives (%s): SHA-512, Keccak/x4, AES-128, GF(2^136), F_251, Ed25519\n",
           mode_label);
    return 0;
}

static int run_scheme_suite(const char *mode_label) {
    const uint8_t msg[] = "libpolaron Valgrind ctgrind end-to-end taint verification";
    const size_t msg_len = sizeof(msg) - 1;

    /* 1. Polaron-128s KeyGen (ZERO declassifications!) & Sign */
    {
        uint8_t seed[32], opt_rand[32], sk[POLARON128S_SK_BYTES], pk[POLARON128S_PK_BYTES];
        uint8_t sig[POLARON128S_SIG_BYTES];
        fill_pattern(seed, 32, 101);
        fill_pattern(opt_rand, 32, 102);
        POLARON_CT_SECRET(seed, 32);
        POLARON_CT_SECRET(opt_rand, 32);

        if (polaron128s_keygen_seed(pk, sk, seed) != 0) return -1;
        if (polaron128s_sign_hedged(sig, msg, msg_len, sk, opt_rand) != 0) return -1;

        POLARON_CT_DECLASSIFY(pk, sizeof(pk));
        POLARON_CT_DECLASSIFY(sig, sizeof(sig));
        if (polaron128s_verify(sig, msg, msg_len, pk) != 0) {
            fprintf(stderr, "FAIL: ctgrind Polaron-128s verify failed!\n");
            return -1;
        }
    }
    printf("  [PASS] Polaron-128s KeyGen & Sign (%s): 0 secret-dependent branches/lookups\n",
           mode_label);

    /* 2. Polaron-128f KeyGen & Sign */
    {
        uint8_t seed[32], opt_rand[32], sk[POLARON128F_SK_BYTES], pk[POLARON128F_PK_BYTES];
        uint8_t sig[POLARON128F_SIG_BYTES];
        fill_pattern(seed, 32, 111);
        fill_pattern(opt_rand, 32, 112);
        POLARON_CT_SECRET(seed, 32);
        POLARON_CT_SECRET(opt_rand, 32);

        if (polaron128f_keygen_seed(pk, sk, seed) != 0) return -1;
        if (polaron128f_sign_hedged(sig, msg, msg_len, sk, opt_rand) != 0) return -1;

        POLARON_CT_DECLASSIFY(pk, sizeof(pk));
        POLARON_CT_DECLASSIFY(sig, sizeof(sig));
        if (polaron128f_verify(sig, msg, msg_len, pk) != 0) {
            fprintf(stderr, "FAIL: ctgrind Polaron-128f verify failed!\n");
            return -1;
        }
    }
    printf("  [PASS] Polaron-128f KeyGen & Sign (%s): 0 secret-dependent branches/lookups\n",
           mode_label);

    /* 3. Hybrid Composite: Ed25519 + Polaron-128s */
    {
        uint8_t seed[32], opt_rand[32], sk[POLARON_HYBRID_128S_SK_BYTES];
        uint8_t pk[POLARON_HYBRID_128S_PK_BYTES], sig[POLARON_HYBRID_128S_SIG_BYTES];
        fill_pattern(seed, 32, 121);
        fill_pattern(opt_rand, 32, 122);
        POLARON_CT_SECRET(seed, 32);
        POLARON_CT_SECRET(opt_rand, 32);

        if (polaron_hybrid_128s_keygen_seed(pk, sk, seed) != 0) return -1;
        if (polaron_hybrid_128s_sign_hedged(sig, msg, msg_len, sk, opt_rand) != 0) return -1;

        POLARON_CT_DECLASSIFY(pk, sizeof(pk));
        POLARON_CT_DECLASSIFY(sig, sizeof(sig));
        if (polaron_hybrid_128s_verify(sig, msg, msg_len, pk) != 0) {
            fprintf(stderr, "FAIL: ctgrind Ed25519+Polaron-128s verify failed!\n");
            return -1;
        }
    }
    printf("  [PASS] Ed25519 + Polaron-128s KeyGen & Sign (%s): 0 secret leaks\n", mode_label);

    /* 4. Hybrid Composite: Ed25519 + Polaron-128f */
    {
        uint8_t seed[32], opt_rand[32], sk[POLARON_HYBRID_128F_SK_BYTES];
        uint8_t pk[POLARON_HYBRID_128F_PK_BYTES], sig[POLARON_HYBRID_128F_SIG_BYTES];
        fill_pattern(seed, 32, 131);
        fill_pattern(opt_rand, 32, 132);
        POLARON_CT_SECRET(seed, 32);
        POLARON_CT_SECRET(opt_rand, 32);

        if (polaron_hybrid_128f_keygen_seed(pk, sk, seed) != 0) return -1;
        if (polaron_hybrid_128f_sign_hedged(sig, msg, msg_len, sk, opt_rand) != 0) return -1;

        POLARON_CT_DECLASSIFY(pk, sizeof(pk));
        POLARON_CT_DECLASSIFY(sig, sizeof(sig));
        if (polaron_hybrid_128f_verify(sig, msg, msg_len, pk) != 0) {
            fprintf(stderr, "FAIL: ctgrind Ed25519+Polaron-128f verify failed!\n");
            return -1;
        }
    }
    printf("  [PASS] Ed25519 + Polaron-128f KeyGen & Sign (%s): 0 secret leaks\n", mode_label);

    return 0;
}

int main(void) {
    printf("==========================================================================\n");
    printf("libpolaron Valgrind ctgrind Constant-Time Taint Verification\n");
    printf("RUNNING_ON_VALGRIND=%u\n", (unsigned)RUNNING_ON_VALGRIND);
    printf("==========================================================================\n\n");

    if (!RUNNING_ON_VALGRIND) {
        fprintf(stderr, "ERROR: test_ctgrind MUST be executed under `valgrind --error-exitcode=1`!\n");
        return 1;
    }

    uint32_t hw = polaron_cpu_features();
    int has_simd = (hw & (POLARON_CPU_AVX2 | POLARON_CPU_AES | POLARON_CPU_PCLMUL)) != 0;

    if (has_simd) {
        printf("[1] Active x86_64 SIMD Path (AVX2 / AES-NI / PCLMULQDQ)\n");
        if (run_primitive_suite("SIMD") != 0) return 1;
        if (run_scheme_suite("SIMD") != 0) return 1;
        printf("\n");

        printf("[2] Forced Portable C99 Fallback Path (Zero SIMD Intrinsics)\n");
        polaron_cpu_set_override(0U, 1);
        if (run_primitive_suite("Portable C99") != 0) return 1;
        if (run_scheme_suite("Portable C99") != 0) return 1;
        polaron_cpu_set_override(0U, 0);
    } else {
        printf("[1] Portable C99 Path\n");
        if (run_primitive_suite("Portable C99") != 0) return 1;
        if (run_scheme_suite("Portable C99") != 0) return 1;
    }

    printf("\n==========================================================================\n");
    printf("ALL ctgrind CONSTANT-TIME TAINT VERIFICATION CHECKS PASSED (0 LEAKS)!\n");
    printf("==========================================================================\n");
    return 0;
}
