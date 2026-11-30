/*
 * libpolaron C99 Test Suite for Polaron-128s (Pauli F_2 / GF(2^136)):
 *   1. Cross-language bit-for-bit KAT verification against reference_py JSON KATs
 *   2. Runtime SIMD (AES-NI + PCLMULQDQ + AVX2) <-> Portable C99 cross-check
 *   3. Tamper, wrong-message, and wrong-PK rejection checks
 *   4. Bare-metal -O3 C99 latency benchmark (KeyGen / Sign / Verify)
 */

#define _POSIX_C_SOURCE 200809L

#include "polaron.h"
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
    if (n > max_out) return (size_t)-1;
    for (size_t i = 0; i < n; i++) {
        int hi = hex_val(hex[2 * i]);
        int lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return (size_t)-1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n;
}

static const char *find_json_str(const char *cursor, const char *key, size_t *out_len) {
    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *p = strstr(cursor, pattern);
    if (!p) return NULL;
    p += strlen(pattern);
    while (*p == ' ' || *p == ':' || *p == '\t') p++;
    if (*p != '"') return NULL;
    p++;
    const char *end = strchr(p, '"');
    if (!end) return NULL;
    *out_len = (size_t)(end - p);
    return p;
}

static int run_kat_file(const char *path, int verbose) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot open KAT file %s\n", path);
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

    const char *cursor = buf;
    int count = 0;
    while (1) {
        size_t sk_hlen, rand_hlen, pk_hlen, msg_hlen, sig_hlen;
        const char *sk_h   = find_json_str(cursor, "sk_seed_hex", &sk_hlen);
        if (!sk_h) break;
        const char *rand_h = find_json_str(sk_h, "opt_rand_hex", &rand_hlen);
        const char *pk_h   = find_json_str(rand_h, "pk_hex", &pk_hlen);
        const char *msg_h  = find_json_str(pk_h, "msg_hex", &msg_hlen);
        const char *sig_h  = find_json_str(msg_h, "sig_hex", &sig_hlen);
        if (!rand_h || !pk_h || !msg_h || !sig_h) {
            fprintf(stderr, "ERROR: malformed KAT entry %d\n", count);
            free(buf);
            return -1;
        }
        cursor = sig_h + sig_hlen;

        uint8_t sk_seed[POLARON128S_SK_BYTES], opt_rand[32];
        uint8_t pk_exp[POLARON128S_PK_BYTES], pk_got[POLARON128S_PK_BYTES], sk_got[POLARON128S_SK_BYTES];
        uint8_t msg[256];
        uint8_t sig_exp[POLARON128S_SIG_BYTES], sig_got[POLARON128S_SIG_BYTES];

        if (hex_decode(sk_seed, sizeof(sk_seed), sk_h, sk_hlen) != POLARON128S_SK_BYTES ||
            hex_decode(opt_rand, sizeof(opt_rand), rand_h, rand_hlen) != 32 ||
            hex_decode(pk_exp, sizeof(pk_exp), pk_h, pk_hlen) != POLARON128S_PK_BYTES ||
            hex_decode(sig_exp, sizeof(sig_exp), sig_h, sig_hlen) != POLARON128S_SIG_BYTES) {
            fprintf(stderr, "ERROR: hex decode size mismatch on KAT %d\n", count);
            free(buf);
            return -1;
        }
        size_t msg_len = hex_decode(msg, sizeof(msg), msg_h, msg_hlen);
        if (msg_len == (size_t)-1) {
            fprintf(stderr, "ERROR: msg hex decode failed on KAT %d\n", count);
            free(buf);
            return -1;
        }

        if (polaron128s_keygen_seed(pk_got, sk_got, sk_seed) != 0) {
            fprintf(stderr, "ERROR: keygen failed on KAT %d\n", count);
            free(buf);
            return -1;
        }
        if (memcmp(pk_got, pk_exp, POLARON128S_PK_BYTES) != 0) {
            fprintf(stderr, "FAIL: KAT[%d] PK mismatch between Python and C99!\n", count);
            free(buf);
            return -1;
        }

        if (polaron128s_sign_hedged(sig_got, msg, msg_len, sk_got, opt_rand) != 0) {
            fprintf(stderr, "ERROR: sign failed on KAT %d\n", count);
            free(buf);
            return -1;
        }
        if (memcmp(sig_got, sig_exp, POLARON128S_SIG_BYTES) != 0) {
            fprintf(stderr, "FAIL: KAT[%d] Signature mismatch between Python and C99!\n", count);
            free(buf);
            return -1;
        }

        if (polaron128s_verify(sig_got, msg, msg_len, pk_got) != 0) {
            fprintf(stderr, "FAIL: KAT[%d] valid signature rejected!\n", count);
            free(buf);
            return -1;
        }

        /* Negative tamper tests on KAT 0 */
        if (count == 0) {
            uint8_t bad_sig[POLARON128S_SIG_BYTES];
            memcpy(bad_sig, sig_got, sizeof(bad_sig));
            bad_sig[1500] ^= 0x01;
            if (polaron128s_verify(bad_sig, msg, msg_len, pk_got) == 0) {
                fprintf(stderr, "FAIL: 1-bit tampered signature accepted!\n");
                free(buf);
                return -1;
            }

            memcpy(bad_sig, sig_got, sizeof(bad_sig));
            bad_sig[POLARON128S_SIG_BYTES - 1] ^= 0x80;
            if (polaron128s_verify(bad_sig, msg, msg_len, pk_got) == 0) {
                fprintf(stderr, "FAIL: tampered hidden_lc accepted!\n");
                free(buf);
                return -1;
            }

            const uint8_t alt_msg[1] = { 0x42 };
            if (polaron128s_verify(sig_got, alt_msg, 1, pk_got) == 0) {
                fprintf(stderr, "FAIL: wrong message accepted!\n");
                free(buf);
                return -1;
            }

            uint8_t bad_pk[POLARON128S_PK_BYTES];
            memcpy(bad_pk, pk_got, sizeof(bad_pk));
            bad_pk[40] ^= 0x01;
            if (polaron128s_verify(sig_got, msg, msg_len, bad_pk) == 0) {
                fprintf(stderr, "FAIL: wrong public key accepted!\n");
                free(buf);
                return -1;
            }
        }

        if (verbose) {
            printf("  [PASS] KAT[%d]: Python == C99 bit-for-bit (PK=%u B, Sig=%u B, Verify=OK)\n",
                   count, POLARON128S_PK_BYTES, POLARON128S_SIG_BYTES);
        }
        count++;
    }

    free(buf);
    return (count > 0) ? 0 : -1;
}

int main(int argc, char **argv) {
    const char *kat_path = (argc > 1) ? argv[1] : "../test_vectors/polaron128s_kat.json";
    uint32_t hw = polaron_cpu_features();
    int has_simd = (hw & (POLARON_CPU_AVX2 | POLARON_CPU_AES | POLARON_CPU_PCLMUL)) != 0;
    const char *backend = has_simd ? "AES-NI + PCLMULQDQ + AVX2" : "Portable C99";

    printf("==========================================================================\n");
    printf("libpolaron C99 (Polaron-128s) Cross-Language KAT & Bare-Metal Benchmark\n");
    printf("Active Backend: %s\n", backend);
    printf("==========================================================================\n\n");

    printf("[1] Cross-Language KAT Verification (reference_py <-> constant-time C99)\n");
    if (run_kat_file(kat_path, 1) != 0) {
        return 1;
    }
    if (has_simd) {
        polaron_cpu_set_override(0U, 1);
        if (run_kat_file(kat_path, 0) != 0) {
            fprintf(stderr, "FAIL: Portable C99 fallback KAT check failed!\n");
            return 1;
        }
        polaron_cpu_set_override(0U, 0);
        printf("  [PASS] Runtime-dispatched SIMD == Portable C99 fallback bit-for-bit!\n");
    }
    printf("  [PASS] All tamper, wrong-message, and wrong-PK checks rejected!\n\n");

    const int iters = has_simd ? 20 : 3;
    uint8_t seed[32], opt_rand[32], pk[POLARON128S_PK_BYTES], sk[POLARON128S_SK_BYTES];
    uint8_t sig[POLARON128S_SIG_BYTES];
    for (int i = 0; i < 32; i++) {
        seed[i] = (uint8_t)(i * 7 + 3);
        opt_rand[i] = (uint8_t)(i * 11 + 5);
    }
    const uint8_t msg[] = "Polaron-128s Pauli F_2 bare-metal C99 benchmark payload";

    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        seed[0] = (uint8_t)i;
        polaron128s_keygen_seed(pk, sk, seed);
    }
    double ms_kg = (now_ms() - t0) / iters;

    t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        opt_rand[0] = (uint8_t)i;
        polaron128s_sign_hedged(sig, msg, sizeof(msg) - 1, sk, opt_rand);
    }
    double ms_sign = (now_ms() - t0) / iters;

    int ok_all = 0;
    t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        ok_all |= polaron128s_verify(sig, msg, sizeof(msg) - 1, pk);
    }
    double ms_ver = (now_ms() - t0) / iters;

    printf("[2] Bare-Metal Benchmark (%s, -O3, avg over %d runs)\n", backend, iters);
    printf("  KeyGen: %6.2f ms  (SK=%u B, PK=%u B)\n", ms_kg, POLARON128S_SK_BYTES, POLARON128S_PK_BYTES);
    printf("  Sign:   %6.2f ms  (Sig=%u B = %.2f KB)\n", ms_sign, POLARON128S_SIG_BYTES, POLARON128S_SIG_BYTES / 1024.0);
    printf("  Verify: %6.2f ms  (all_valid=%s)\n", ms_ver, ok_all == 0 ? "True" : "False");
    printf("==========================================================================\n");
    return (ok_all == 0) ? 0 : 1;
}
