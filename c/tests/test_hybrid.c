/*
 * libpolaron C99 Test Suite for Standalone RFC 8032 Ed25519 & Hybrid Composites:
 *   1. FIPS 180-4 SHA-512 Known Answer Tests (incl. multi-block & streaming)
 *   2. Official RFC 8032 Section 7.1 Ed25519 Test Vectors (Tests 1, 2, 3)
 *      + strict canonical S < L, y < p, !(x == 0 && sign == 1) negative tests
 *   3. Cross-language bit-for-bit KAT verification for BOTH
 *      Ed25519 + Polaron-128f and Ed25519 + Polaron-128s (SIMD & Portable C99)
 *   4. Composite security tests: Ed25519-only tamper, Polaron-only tamper,
 *      domain-separation / stripping rejection, PK-half tamper, wrong message
 *   5. Bare-metal -O3 C99 latency benchmarks
 */

#define _POSIX_C_SOURCE 200809L

#include "polaron.h"
#include "sha512.h"
#include "ed25519.h"
#include "cpu_features.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t hex_decode(uint8_t *out, size_t max_out, const char *hex, size_t hex_len) {
    size_t n = hex_len / 2;
    if ((hex_len & 1U) || n > max_out) return (size_t)-1;
    for (size_t i = 0; i < n; i++) {
        int hi = hex_val(hex[2 * i]);
        int lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return (size_t)-1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n;
}

static const char *find_json_str(const char *cursor, const char *end_limit, const char *key, size_t *out_len) {
    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *p = strstr(cursor, pattern);
    if (!p || (end_limit && p >= end_limit)) return NULL;
    p += strlen(pattern);
    while (*p == ' ' || *p == ':' || *p == '\t') p++;
    if (*p != '"') return NULL;
    p++;
    const char *end = strchr(p, '"');
    if (!end || (end_limit && end > end_limit)) return NULL;
    *out_len = (size_t)(end - p);
    return p;
}

/* =========================================================================
 * [1] FIPS 180-4 SHA-512 Known Answer Tests
 * ========================================================================= */

static int test_sha512_kats(void) {
    static const struct {
        const char *msg;
        const char *exp_hex;
    } cases[3] = {
        {
            "",
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
            "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        },
        {
            "abc",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        },
        {
            "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
            "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
            "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        }
    };

    for (int i = 0; i < 3; i++) {
        uint8_t got[64], got_stream[64], exp[64];
        size_t len = strlen(cases[i].msg);
        if (hex_decode(exp, 64, cases[i].exp_hex, 128) != 64) return -1;

        sha512_once(got, (const uint8_t *)cases[i].msg, len);
        if (memcmp(got, exp, 64) != 0) {
            fprintf(stderr, "FAIL: SHA-512 KAT[%d] mismatch!\n", i);
            return -1;
        }

        /* Verify byte-by-byte streaming update matches one-shot */
        sha512_ctx ctx;
        sha512_init(&ctx);
        for (size_t k = 0; k < len; k++) {
            sha512_update(&ctx, (const uint8_t *)(cases[i].msg + k), 1);
        }
        sha512_final(got_stream, &ctx);
        if (memcmp(got_stream, exp, 64) != 0) {
            fprintf(stderr, "FAIL: SHA-512 streaming KAT[%d] mismatch!\n", i);
            return -1;
        }
    }
    printf("  [PASS] FIPS 180-4 SHA-512 KATs (empty, 'abc', 112-byte 2-block, streaming)\n");
    return 0;
}

/* =========================================================================
 * [2] Official RFC 8032 Section 7.1 Ed25519 Test Vectors & Canonical Checks
 * ========================================================================= */

static int test_rfc8032_ed25519(void) {
    static const struct {
        const char *sk_hex;
        const char *pk_hex;
        const char *msg_hex;
        const char *sig_hex;
    } rfc_vecs[3] = {
        {
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        },
        {
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        },
        {
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        }
    };

    uint8_t pk_ref[32], sig_ref[64];
    for (int i = 0; i < 3; i++) {
        uint8_t sk[32], pk_exp[32], pk_got[32], msg[16], sig_exp[64], sig_got[64];
        if (hex_decode(sk, 32, rfc_vecs[i].sk_hex, 64) != 32 ||
            hex_decode(pk_exp, 32, rfc_vecs[i].pk_hex, 64) != 32 ||
            hex_decode(sig_exp, 64, rfc_vecs[i].sig_hex, 128) != 64) {
            return -1;
        }
        size_t msg_len = hex_decode(msg, sizeof(msg), rfc_vecs[i].msg_hex, strlen(rfc_vecs[i].msg_hex));

        ed25519_keygen_seed(pk_got, sk);
        if (memcmp(pk_got, pk_exp, 32) != 0) {
            fprintf(stderr, "FAIL: RFC 8032 Ed25519 Test %d PK mismatch!\n", i + 1);
            return -1;
        }

        ed25519_sign(sig_got, msg, msg_len, sk, pk_got);
        if (memcmp(sig_got, sig_exp, 64) != 0) {
            fprintf(stderr, "FAIL: RFC 8032 Ed25519 Test %d SIG mismatch!\n", i + 1);
            return -1;
        }

        if (ed25519_verify(sig_got, msg, msg_len, pk_got) != 0) {
            fprintf(stderr, "FAIL: RFC 8032 Ed25519 Test %d verify rejected!\n", i + 1);
            return -1;
        }

        if (i == 0) {
            memcpy(pk_ref, pk_got, 32);
            memcpy(sig_ref, sig_got, 64);
        }
    }

    /* Strict canonical negative checks on Test 1 (empty message) */
    uint8_t bad_sig[64], bad_pk[32];

    /* (a) Non-canonical S = S + L (still mathematically valid mod L, MUST be rejected) */
    static const uint8_t L_ORD[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    };
    memcpy(bad_sig, sig_ref, 64);
    unsigned int carry = 0;
    for (int i = 0; i < 32; i++) {
        unsigned int sum = (unsigned int)bad_sig[32 + i] + (unsigned int)L_ORD[i] + carry;
        bad_sig[32 + i] = (uint8_t)(sum & 0xFFU);
        carry = sum >> 8;
    }
    if (ed25519_verify(bad_sig, NULL, 0, pk_ref) == 0) {
        fprintf(stderr, "FAIL: Ed25519 accepted malleable S + L >= L!\n");
        return -1;
    }

    /* (b) Exact S == L MUST be rejected */
    memcpy(bad_sig, sig_ref, 64);
    memcpy(bad_sig + 32, L_ORD, 32);
    if (ed25519_verify(bad_sig, NULL, 0, pk_ref) == 0) {
        fprintf(stderr, "FAIL: Ed25519 accepted S == L!\n");
        return -1;
    }

    /* (c) Non-canonical y == p (0xed, 0xff..0xff, 0x7f) in PK or R MUST be rejected */
    memset(bad_pk, 0xFF, 32);
    bad_pk[0] = 0xED;
    bad_pk[31] = 0x7F;
    if (ed25519_verify(sig_ref, NULL, 0, bad_pk) == 0) {
        fprintf(stderr, "FAIL: Ed25519 accepted non-canonical y == p in PK!\n");
        return -1;
    }
    memcpy(bad_sig, sig_ref, 64);
    memcpy(bad_sig, bad_pk, 32);
    if (ed25519_verify(bad_sig, NULL, 0, pk_ref) == 0) {
        fprintf(stderr, "FAIL: Ed25519 accepted non-canonical y == p in R!\n");
        return -1;
    }

    /* (d) Invalid encoding x == 0 with sign bit == 1 (y = 1, sign = 1) MUST be rejected */
    memset(bad_pk, 0x00, 32);
    bad_pk[0] = 0x01;
    bad_pk[31] = 0x80;
    if (ed25519_verify(sig_ref, NULL, 0, bad_pk) == 0) {
        fprintf(stderr, "FAIL: Ed25519 accepted x == 0 && sign == 1!\n");
        return -1;
    }

    /* (e) 1-bit tamper on R, S, and wrong message */
    memcpy(bad_sig, sig_ref, 64);
    bad_sig[10] ^= 0x01;
    if (ed25519_verify(bad_sig, NULL, 0, pk_ref) == 0) return -1;
    memcpy(bad_sig, sig_ref, 64);
    bad_sig[42] ^= 0x01;
    if (ed25519_verify(bad_sig, NULL, 0, pk_ref) == 0) return -1;
    const uint8_t alt[1] = { 0x01 };
    if (ed25519_verify(sig_ref, alt, 1, pk_ref) == 0) return -1;

    printf("  [PASS] Official RFC 8032 Section 7.1 Ed25519 Tests 1-3 + canonical S<L / y<p / x!=0 checks\n");
    return 0;
}

/* =========================================================================
 * [3] Cross-Language Hybrid KAT Verification + Composite Security Checks
 * ========================================================================= */

static int run_hybrid_kat_section(
    const char *section_start,
    const char *section_end,
    int is_128s,
    int verbose
) {
    const size_t pk_bytes  = is_128s ? POLARON_HYBRID_128S_PK_BYTES  : POLARON_HYBRID_128F_PK_BYTES;
    const size_t sig_bytes = is_128s ? POLARON_HYBRID_128S_SIG_BYTES : POLARON_HYBRID_128F_SIG_BYTES;
    const char *label      = is_128s ? "Ed25519+Polaron-128s" : "Ed25519+Polaron-128f";

    const char *cursor = section_start;
    int count = 0;
    while (1) {
        size_t sk_hlen, rand_hlen, pk_hlen, msg_hlen, sig_hlen;
        const char *sk_h = find_json_str(cursor, section_end, "sk_seed_hex", &sk_hlen);
        if (!sk_h) break;
        const char *rand_h = find_json_str(sk_h, section_end, "opt_rand_hex", &rand_hlen);
        const char *pk_h   = find_json_str(rand_h, section_end, "pk_hex", &pk_hlen);
        const char *msg_h  = find_json_str(pk_h, section_end, "msg_hex", &msg_hlen);
        const char *sig_h  = find_json_str(msg_h, section_end, "sig_hex", &sig_hlen);
        if (!rand_h || !pk_h || !msg_h || !sig_h) {
            fprintf(stderr, "ERROR: malformed %s KAT entry %d\n", label, count);
            return -1;
        }
        cursor = sig_h + sig_hlen;

        uint8_t sk_seed[32], opt_rand[32], sk_got[32], msg[256];
        uint8_t pk_exp[POLARON_HYBRID_128F_PK_BYTES], pk_got[POLARON_HYBRID_128F_PK_BYTES];
        uint8_t sig_exp[POLARON_HYBRID_128F_SIG_BYTES], sig_got[POLARON_HYBRID_128F_SIG_BYTES];

        if (hex_decode(sk_seed, 32, sk_h, sk_hlen) != 32 ||
            hex_decode(opt_rand, 32, rand_h, rand_hlen) != 32 ||
            hex_decode(pk_exp, sizeof(pk_exp), pk_h, pk_hlen) != pk_bytes ||
            hex_decode(sig_exp, sizeof(sig_exp), sig_h, sig_hlen) != sig_bytes) {
            fprintf(stderr, "ERROR: hex decode size mismatch on %s KAT %d\n", label, count);
            return -1;
        }
        size_t msg_len = hex_decode(msg, sizeof(msg), msg_h, msg_hlen);
        if (msg_len == (size_t)-1) return -1;

        int rc_kg = is_128s
            ? polaron_hybrid_128s_keygen_seed(pk_got, sk_got, sk_seed)
            : polaron_hybrid_128f_keygen_seed(pk_got, sk_got, sk_seed);
        if (rc_kg != 0 || memcmp(pk_got, pk_exp, pk_bytes) != 0) {
            fprintf(stderr, "FAIL: %s KAT[%d] PK mismatch between Python and C99!\n", label, count);
            return -1;
        }

        const uint8_t *msg_ptr = (msg_len == 0) ? NULL : msg;
        int rc_sign = is_128s
            ? polaron_hybrid_128s_sign_hedged(sig_got, msg_ptr, msg_len, sk_got, opt_rand)
            : polaron_hybrid_128f_sign_hedged(sig_got, msg_ptr, msg_len, sk_got, opt_rand);
        if (rc_sign != 0 || memcmp(sig_got, sig_exp, sig_bytes) != 0) {
            fprintf(stderr, "FAIL: %s KAT[%d] SIG mismatch between Python and C99!\n", label, count);
            return -1;
        }

        int rc_ver = is_128s
            ? polaron_hybrid_128s_verify(sig_got, msg_ptr, msg_len, pk_got)
            : polaron_hybrid_128f_verify(sig_got, msg_ptr, msg_len, pk_got);
        if (rc_ver != 0) {
            fprintf(stderr, "FAIL: %s KAT[%d] valid signature rejected!\n", label, count);
            return -1;
        }

        /* Composite security negative checks on KAT 1 (non-empty message) */
        if (count == 1) {
            uint8_t bad_sig[POLARON_HYBRID_128F_SIG_BYTES];
            uint8_t bad_pk[POLARON_HYBRID_128F_PK_BYTES];

            /* 1. Flip 1 bit in Ed25519 half ONLY (Polaron half remains valid) */
            memcpy(bad_sig, sig_got, sig_bytes);
            bad_sig[17] ^= 0x01;
            int v1 = is_128s
                ? polaron_hybrid_128s_verify(bad_sig, msg, msg_len, pk_got)
                : polaron_hybrid_128f_verify(bad_sig, msg, msg_len, pk_got);
            if (v1 == 0) {
                fprintf(stderr, "FAIL: %s accepted tampered Ed25519 signature half!\n", label);
                return -1;
            }

            /* 2. Flip 1 bit in Polaron half ONLY (Ed25519 half remains valid) */
            memcpy(bad_sig, sig_got, sig_bytes);
            bad_sig[64 + 1234] ^= 0x01;
            int v2 = is_128s
                ? polaron_hybrid_128s_verify(bad_sig, msg, msg_len, pk_got)
                : polaron_hybrid_128f_verify(bad_sig, msg, msg_len, pk_got);
            if (v2 == 0) {
                fprintf(stderr, "FAIL: %s accepted tampered Polaron signature half!\n", label);
                return -1;
            }

            /* 3. Flip 1 bit in Ed25519 PK half */
            memcpy(bad_pk, pk_got, pk_bytes);
            bad_pk[5] ^= 0x01;
            int v3 = is_128s
                ? polaron_hybrid_128s_verify(sig_got, msg, msg_len, bad_pk)
                : polaron_hybrid_128f_verify(sig_got, msg, msg_len, bad_pk);
            if (v3 == 0) {
                fprintf(stderr, "FAIL: %s accepted tampered Ed25519 PK half!\n", label);
                return -1;
            }

            /* 4. Flip 1 bit in Polaron PK half (tests BOTH Polaron check AND PK-binding in Ed25519 M') */
            memcpy(bad_pk, pk_got, pk_bytes);
            bad_pk[40] ^= 0x01;
            int v4 = is_128s
                ? polaron_hybrid_128s_verify(sig_got, msg, msg_len, bad_pk)
                : polaron_hybrid_128f_verify(sig_got, msg, msg_len, bad_pk);
            if (v4 == 0) {
                fprintf(stderr, "FAIL: %s accepted tampered Polaron PK half!\n", label);
                return -1;
            }

            /* 5. Cross-protocol stripping / domain-separation check:
             *    Neither raw component signature may verify directly over raw `msg`. */
            if (ed25519_verify(sig_got, msg, msg_len, pk_got) == 0) {
                fprintf(stderr, "FAIL: %s Ed25519 component verified on raw msg (stripping bug)!\n", label);
                return -1;
            }
            int v_strip_pq = is_128s
                ? polaron128s_verify(sig_got + 64, msg, msg_len, pk_got + 32)
                : polaron128f_verify(sig_got + 64, msg, msg_len, pk_got + 32);
            if (v_strip_pq == 0) {
                fprintf(stderr, "FAIL: %s Polaron component verified on raw msg (stripping bug)!\n", label);
                return -1;
            }

            /* 6. Wrong message MUST fail */
            const uint8_t wrong_msg[] = "wrong message";
            int v6 = is_128s
                ? polaron_hybrid_128s_verify(sig_got, wrong_msg, sizeof(wrong_msg) - 1, pk_got)
                : polaron_hybrid_128f_verify(sig_got, wrong_msg, sizeof(wrong_msg) - 1, pk_got);
            if (v6 == 0) {
                fprintf(stderr, "FAIL: %s accepted wrong message!\n", label);
                return -1;
            }
        }

        if (verbose) {
            printf("  [PASS] [%s] KAT[%d]: Python == C99 bit-for-bit (PK=%zu B, Sig=%zu B, Verify=OK)\n",
                   label, count, pk_bytes, sig_bytes);
        }
        count++;
    }
    return (count == 3) ? 0 : -1;
}

static int run_hybrid_kat_file(const char *path, int verbose) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open hybrid KAT file %s\n", path);
        return -1;
    }
    fseek(fp, 0, SEEK_END);
    long fsize = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    char *buf = (char *)malloc((size_t)fsize + 1);
    if (!buf) {
        fclose(fp);
        return -1;
    }
    size_t got = fread(buf, 1, (size_t)fsize, fp);
    fclose(fp);
    buf[got] = '\0';

    const char *sec_f = strstr(buf, "\"ed25519_polaron128f\"");
    const char *sec_s = strstr(buf, "\"ed25519_polaron128s\"");
    if (!sec_f || !sec_s || sec_s <= sec_f) {
        fprintf(stderr, "ERROR: missing hybrid sections in %s\n", path);
        free(buf);
        return -1;
    }

    int rc = 0;
    if (run_hybrid_kat_section(sec_f, sec_s, 0, verbose) != 0) rc = -1;
    if (rc == 0 && run_hybrid_kat_section(sec_s, buf + got, 1, verbose) != 0) rc = -1;
    free(buf);
    return rc;
}

int main(int argc, char **argv) {
    const char *kat_path = (argc > 1) ? argv[1] : "../test_vectors/polaron_hybrid_kat.json";
    uint32_t hw = polaron_cpu_features();
    int has_simd = (hw & (POLARON_CPU_AVX2 | POLARON_CPU_AES | POLARON_CPU_PCLMUL)) != 0;
    const char *backend = has_simd ? "SIMD (AVX2 + AES-NI + PCLMULQDQ)" : "Portable C99";

    printf("==========================================================================\n");
    printf("libpolaron C99 Hybrid Composite Test Suite (Ed25519 + Polaron-128f/128s)\n");
    printf("Active Backend: %s\n", backend);
    printf("==========================================================================\n\n");

    printf("[1] Standalone Cryptographic Primitives (SHA-512 & RFC 8032 Ed25519)\n");
    if (test_sha512_kats() != 0) return 1;
    if (test_rfc8032_ed25519() != 0) return 1;
    printf("\n");

    printf("[2] Cross-Language Hybrid KAT Verification (reference_py <-> C99)\n");
    if (run_hybrid_kat_file(kat_path, 1) != 0) return 1;
    if (has_simd) {
        polaron_cpu_set_override(0U, 1);
        if (run_hybrid_kat_file(kat_path, 0) != 0) {
            fprintf(stderr, "FAIL: Portable C99 fallback hybrid KAT check failed!\n");
            return 1;
        }
        polaron_cpu_set_override(0U, 0);
        printf("  [PASS] Runtime-dispatched SIMD == Portable C99 fallback bit-for-bit!\n");
    }
    printf("  [PASS] All Ed25519-only, Polaron-only, PK-half, and stripping checks rejected!\n\n");

    /* [3] Bare-metal benchmarks */
    const int iters = has_simd ? 10 : 3;
    uint8_t seed[32], opt_rand[32];
    for (int i = 0; i < 32; i++) {
        seed[i] = (uint8_t)(i * 13 + 7);
        opt_rand[i] = (uint8_t)(i * 17 + 11);
    }
    const uint8_t msg[] = "Ed25519 + Polaron Hybrid Composite bare-metal C99 benchmark";

    /* Ed25519 standalone */
    uint8_t ed_pk[32], ed_sig[64];
    double t0 = now_ms();
    for (int i = 0; i < 50; i++) {
        seed[0] = (uint8_t)i;
        ed25519_keygen_seed(ed_pk, seed);
    }
    double ed_kg = (now_ms() - t0) / 50.0;
    t0 = now_ms();
    for (int i = 0; i < 50; i++) {
        ed25519_sign(ed_sig, msg, sizeof(msg) - 1, seed, ed_pk);
    }
    double ed_sign = (now_ms() - t0) / 50.0;
    int ed_ok = 0;
    t0 = now_ms();
    for (int i = 0; i < 50; i++) {
        ed_ok |= ed25519_verify(ed_sig, msg, sizeof(msg) - 1, ed_pk);
    }
    double ed_ver = (now_ms() - t0) / 50.0;

    /* Ed25519 + Polaron-128f */
    uint8_t pk_f[POLARON_HYBRID_128F_PK_BYTES], sk_f[POLARON_HYBRID_128F_SK_BYTES];
    uint8_t sig_f[POLARON_HYBRID_128F_SIG_BYTES];
    t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        seed[0] = (uint8_t)i;
        polaron_hybrid_128f_keygen_seed(pk_f, sk_f, seed);
    }
    double hf_kg = (now_ms() - t0) / iters;
    t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        opt_rand[0] = (uint8_t)i;
        polaron_hybrid_128f_sign_hedged(sig_f, msg, sizeof(msg) - 1, sk_f, opt_rand);
    }
    double hf_sign = (now_ms() - t0) / iters;
    int hf_ok = 0;
    t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        hf_ok |= polaron_hybrid_128f_verify(sig_f, msg, sizeof(msg) - 1, pk_f);
    }
    double hf_ver = (now_ms() - t0) / iters;

    /* Ed25519 + Polaron-128s */
    uint8_t pk_s[POLARON_HYBRID_128S_PK_BYTES], sk_s[POLARON_HYBRID_128S_SK_BYTES];
    uint8_t sig_s[POLARON_HYBRID_128S_SIG_BYTES];
    t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        seed[0] = (uint8_t)i;
        polaron_hybrid_128s_keygen_seed(pk_s, sk_s, seed);
    }
    double hs_kg = (now_ms() - t0) / iters;
    t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        opt_rand[0] = (uint8_t)i;
        polaron_hybrid_128s_sign_hedged(sig_s, msg, sizeof(msg) - 1, sk_s, opt_rand);
    }
    double hs_sign = (now_ms() - t0) / iters;
    int hs_ok = 0;
    t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        hs_ok |= polaron_hybrid_128s_verify(sig_s, msg, sizeof(msg) - 1, pk_s);
    }
    double hs_ver = (now_ms() - t0) / iters;

    printf("[3] Bare-Metal Benchmarks (%s, -O3)\n", backend);
    printf("  Ed25519 (portable C99):    KeyGen %5.2f ms | Sign %5.2f ms | Verify %5.2f ms\n",
           ed_kg, ed_sign, ed_ver);
    printf("  Ed25519 + Polaron-128f:    KeyGen %5.2f ms | Sign %5.2f ms | Verify %5.2f ms  (PK=%u B, Sig=%u B)\n",
           hf_kg, hf_sign, hf_ver, POLARON_HYBRID_128F_PK_BYTES, POLARON_HYBRID_128F_SIG_BYTES);
    printf("  Ed25519 + Polaron-128s:    KeyGen %5.2f ms | Sign %5.2f ms | Verify %5.2f ms  (PK=%u B, Sig=%u B)\n",
           hs_kg, hs_sign, hs_ver, POLARON_HYBRID_128S_PK_BYTES, POLARON_HYBRID_128S_SIG_BYTES);
    printf("==========================================================================\n");
    return (ed_ok == 0 && hf_ok == 0 && hs_ok == 0) ? 0 : 1;
}
