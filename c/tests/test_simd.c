/*
 * libpolaron Phase 2 SIMD Primitives Verification & Benchmark Suite:
 *   1. 4-way Keccak-f[1600] (AVX2 vs Portable C99 vs Scalar FIPS-202)
 *   2. F_251 AVX2 dot-product & leaf-accumulation kernels vs Portable C99
 *   3. Constant-time AES-128 (AES-NI vs Bitsliced C99 vs NIST FIPS-197 KATs)
 *   4. Constant-time GF(2^136) (PCLMULQDQ vs Portable C99 + field axioms)
 */

#define _POSIX_C_SOURCE 200809L

#include "cpu_features.h"
#include "keccak.h"
#include "keccak_x4.h"
#include "polaron_arith.h"
#include "aes128.h"
#include "gf2_136.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static void fill_rand(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)(xorshift64() & 0xFFU);
    }
}

static gf2_136 rand_gf136(void) {
    gf2_136 a;
    a.lo  = xorshift64();
    a.mid = xorshift64();
    a.hi  = xorshift64() & 0xFFULL;
    return a;
}

/* =========================================================================
 * [1] 4-Way Keccak-f[1600] Verification & Benchmark
 * ========================================================================= */
static int test_keccak_x4(uint32_t hw) {
    const size_t lens[] = { 0, 1, 7, 16, 67, 69, 135, 136, 137, 272, 513 };
    uint8_t in[4][520];
    uint8_t prefix[37];
    fill_rand(prefix, sizeof(prefix));

    for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
        size_t len = lens[li];
        for (int k = 0; k < 4; k++) fill_rand(in[k], len);

        /* Scalar reference */
        uint8_t ref_sha3[4][32], ref_shake[4][200];
        for (int k = 0; k < 4; k++) {
            keccak_ctx ctx;
            sha3_256_init(&ctx);
            sha3_256_absorb(&ctx, prefix, sizeof(prefix));
            sha3_256_absorb(&ctx, in[k], len);
            sha3_256_final(ref_sha3[k], &ctx);

            shake256_init(&ctx);
            shake256_absorb(&ctx, prefix, sizeof(prefix));
            shake256_absorb(&ctx, in[k], len);
            shake256_finalize(&ctx);
            shake256_squeeze(ref_shake[k], sizeof(ref_shake[k]), &ctx);
        }

        /* Test both portable and SIMD paths */
        for (int mode = 0; mode < 2; mode++) {
            if (mode == 1 && !(hw & POLARON_CPU_AVX2)) continue;
            polaron_cpu_set_override(mode == 0 ? 0U : hw, 1);

            uint8_t got_sha3[4][32], got_shake[4][200];
            keccak_x4_ctx ctx4;
            sha3_256_x4_init(&ctx4);
            sha3_256_x4_absorb_same(&ctx4, prefix, sizeof(prefix));
            sha3_256_x4_absorb(&ctx4, in[0], in[1], in[2], in[3], len);
            sha3_256_x4_final(got_sha3[0], got_sha3[1], got_sha3[2], got_sha3[3], &ctx4);

            shake256_x4_init(&ctx4);
            shake256_x4_absorb_same(&ctx4, prefix, sizeof(prefix));
            shake256_x4_absorb(&ctx4, in[0], in[1], in[2], in[3], len);
            shake256_x4_finalize(&ctx4);
            shake256_x4_squeeze(got_shake[0], got_shake[1], got_shake[2], got_shake[3], 200, &ctx4);

            for (int k = 0; k < 4; k++) {
                if (memcmp(got_sha3[k], ref_sha3[k], 32) != 0) {
                    fprintf(stderr, "FAIL: sha3_256_x4 mismatch (mode=%d len=%zu lane=%d)\n", mode, len, k);
                    return -1;
                }
                if (memcmp(got_shake[k], ref_shake[k], 200) != 0) {
                    fprintf(stderr, "FAIL: shake256_x4 mismatch (mode=%d len=%zu lane=%d)\n", mode, len, k);
                    return -1;
                }
            }
        }
    }
    polaron_cpu_set_override(0, 0);

    /* Benchmark 10,000 permutations */
    const int N = 10000;
    uint64_t st1[25] = { 1, 2, 3, 4 };
    uint64_t st4[100] = { 1, 2, 3, 4 };

    double t0 = now_ms();
    for (int i = 0; i < N; i++) keccak_f1600(st1);
    double us_1x = (now_ms() - t0) * 1000.0 / N;

    polaron_cpu_set_override(0U, 1);
    t0 = now_ms();
    for (int i = 0; i < N; i++) keccak_f1600_x4(st4);
    double us_4x_port = (now_ms() - t0) * 1000.0 / (N * 4.0);

    polaron_cpu_set_override(0, 0);
    double us_4x_simd = us_4x_port;
    if (hw & POLARON_CPU_AVX2) {
        t0 = now_ms();
        for (int i = 0; i < N; i++) keccak_f1600_x4(st4);
        us_4x_simd = (now_ms() - t0) * 1000.0 / (N * 4.0);
    }

    printf("  [PASS] Keccak-f[1600] 4-way == scalar FIPS-202 across all boundary lengths\n");
    if (hw & POLARON_CPU_AVX2) {
        printf("         Scalar 1x: %.3f us/perm | 4-way Portable: %.3f us/lane | 4-way AVX2: %.3f us/lane (%.2fx)\n",
               us_1x, us_4x_port, us_4x_simd, us_1x / us_4x_simd);
    } else {
        printf("         Scalar 1x: %.3f us/perm | 4-way Portable: %.3f us/lane | AVX2: N/A (portable build)\n",
               us_1x, us_4x_port);
    }
    return 0;
}

/* =========================================================================
 * [2] F_251 AVX2 Vector Kernels Verification & Benchmark
 * ========================================================================= */
static int test_arith_f251(uint32_t hw) {
    const size_t lens[] = { 0, 1, 7, 8, 15, 16, 17, 31, 32, 33, 56, 73, 91, 1596 };
    uint8_t a[1600], b[4][1600];

    for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
        size_t len = lens[li];
        for (size_t i = 0; i < len; i++) {
            a[i] = (uint8_t)(xorshift64() % 251U);
            for (int k = 0; k < 4; k++) b[k][i] = (uint8_t)(xorshift64() % 251U);
        }
        /* Also test max-value boundary (250 * 250) on len == 1596 */
        if (len == 1596) {
            memset(a, 250, len);
            memset(b[0], 250, len);
        }

        polaron_cpu_set_override(0U, 1);
        uint32_t ref1 = polaron_dot_u8(a, b[0], len);
        uint32_t ref4[4];
        polaron_dot_u8_x4(ref4, a, b[0], b[1], b[2], b[3], len);

        uint32_t u_ref[96] = {0}, v_ref[96] = {0}, q_ref[96] = {0};
        if (len <= 96) {
            polaron_leaf_acc_sign(u_ref, v_ref, a, 249U, len);
            polaron_leaf_acc_verify(q_ref, a, 173U, len);
        }

        if (hw & POLARON_CPU_AVX2) {
            polaron_cpu_set_override(hw, 1);
            uint32_t got1 = polaron_dot_u8(a, b[0], len);
            uint32_t got4[4];
            polaron_dot_u8_x4(got4, a, b[0], b[1], b[2], b[3], len);

            if (got1 != ref1 || memcmp(got4, ref4, sizeof(ref4)) != 0) {
                fprintf(stderr, "FAIL: polaron_dot_u8 AVX2 mismatch at len=%zu\n", len);
                return -1;
            }
            if (len <= 96) {
                uint32_t u_got[96] = {0}, v_got[96] = {0}, q_got[96] = {0};
                polaron_leaf_acc_sign(u_got, v_got, a, 249U, len);
                polaron_leaf_acc_verify(q_got, a, 173U, len);
                if (memcmp(u_got, u_ref, sizeof(u_ref)) != 0 ||
                    memcmp(v_got, v_ref, sizeof(v_ref)) != 0 ||
                    memcmp(q_got, q_ref, sizeof(q_ref)) != 0) {
                    fprintf(stderr, "FAIL: polaron_leaf_acc AVX2 mismatch at len=%zu\n", len);
                    return -1;
                }
            }
        }
    }
    polaron_cpu_set_override(0, 0);

    /* Benchmark 56 x 4 dot products of length 1596 */
    uint32_t sink = 0, out4[4];
    const int I = 10000;
    polaron_cpu_set_override(0U, 1);
    double t0 = now_ms();
    for (int i = 0; i < I; i++) {
        polaron_dot_u8_x4(out4, a, b[0], b[1], b[2], b[3], 1596);
        sink ^= out4[0];
    }
    double us_port = (now_ms() - t0) * 1000.0 / I;

    polaron_cpu_set_override(0, 0);
    double us_avx2 = us_port;
    if (hw & POLARON_CPU_AVX2) {
        t0 = now_ms();
        for (int i = 0; i < I; i++) {
            polaron_dot_u8_x4(out4, a, b[0], b[1], b[2], b[3], 1596);
            sink ^= out4[0];
        }
        us_avx2 = (now_ms() - t0) * 1000.0 / I;
    }
    (void)sink;

    /* Cross-verify polaron_compact_lt251_136 (count=56 and count=91, AVX2 == Portable == naive) */
    for (int trial = 0; trial < 200; trial++) {
        uint8_t raw[136], ref_out[91], port_out[91], avx_out[91];
        size_t count = (trial & 1) ? 91U : 56U;
        size_t max_rej = (count == 91U) ? 45U : 80U;
        if (trial < 6) {
            /* Deterministic adversarial patterns: 0, 1, 15, 30, max_rej rejections */
            static const size_t rej_counts[6] = { 0, 1, 15, 30, 45, 80 };
            size_t target_rej = rej_counts[trial];
            if (target_rej > max_rej) target_rej = max_rej;
            for (size_t i = 0; i < 136U; i++) {
                raw[i] = (i < target_rej) ? (uint8_t)(251U + (i % 5U)) : (uint8_t)(i % 251U);
            }
        } else {
            for (size_t i = 0; i < 136U; i++) {
                uint8_t bval = (uint8_t)(xorshift64() & 0xFFU);
                /* Stress higher rejection densities (~20%) on half of trials */
                if ((trial % 4) == 0 && (bval < 50U)) bval = (uint8_t)(251U + (bval % 5U));
                raw[i] = bval;
            }
        }
        size_t ref_ok = 0;
        for (size_t i = 0; i < 136U; i++) {
            if (raw[i] < 251U) {
                if (ref_ok < count) ref_out[ref_ok] = raw[i];
                ref_ok++;
            }
        }

        polaron_cpu_set_override(0U, 1);
        size_t p_ok = polaron_compact_lt251_136(port_out, count, raw);
        if (p_ok != ref_ok || (ref_ok >= count && memcmp(port_out, ref_out, count) != 0)) {
            fprintf(stderr, "FAIL: polaron_compact_lt251_136 portable mismatch on trial %d\n", trial);
            return -1;
        }
        if (hw & POLARON_CPU_AVX2) {
            polaron_cpu_set_override(hw, 1);
            size_t a_ok = polaron_compact_lt251_136(avx_out, count, raw);
            if (a_ok != ref_ok || (ref_ok >= count && memcmp(avx_out, ref_out, count) != 0)) {
                fprintf(stderr, "FAIL: polaron_compact_lt251_136 AVX2 mismatch on trial %d\n", trial);
                return -1;
            }
        }
    }
    polaron_cpu_set_override(0, 0);

    printf("  [PASS] F_251 dot_u8 / dot_u8_x4 / leaf_acc / compact_lt251 AVX2 == Portable C99\n");
    if (hw & POLARON_CPU_AVX2) {
        printf("         dot_u8_x4(len=1596): Portable %.3f us | AVX2 %.3f us (%.2fx)\n",
               us_port, us_avx2, us_port / us_avx2);
    } else {
        printf("         dot_u8_x4(len=1596): Portable %.3f us | AVX2: N/A (portable build)\n", us_port);
    }
    return 0;
}

/* =========================================================================
 * [3] Constant-Time AES-128 (NIST FIPS-197 KATs + AES-NI vs Bitsliced C99)
 * ========================================================================= */
static int test_aes128(uint32_t hw) {
    /* NIST FIPS-197 Appendix B */
    static const uint8_t key_b[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    static const uint8_t pt_b[16] = {
        0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
    };
    static const uint8_t ct_b[16] = {
        0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
    };

    /* NIST FIPS-197 Appendix C.1 */
    static const uint8_t key_c1[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    static const uint8_t pt_c1[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    static const uint8_t ct_c1[16] = {
        0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
    };

    for (int mode = 0; mode < 2; mode++) {
        if (mode == 1 && !(hw & POLARON_CPU_AES)) continue;
        polaron_cpu_set_override(mode == 0 ? 0U : hw, 1);

        aes128_ctx ctx;
        uint8_t out[16];

        aes128_init(&ctx, key_b);
        aes128_ecb_encrypt(&ctx, out, pt_b);
        if (memcmp(out, ct_b, 16) != 0) {
            fprintf(stderr, "FAIL: AES-128 FIPS-197 Appendix B mismatch (mode=%d)\n", mode);
            return -1;
        }

        aes128_init(&ctx, key_c1);
        aes128_ecb_encrypt(&ctx, out, pt_c1);
        if (memcmp(out, ct_c1, 16) != 0) {
            fprintf(stderr, "FAIL: AES-128 FIPS-197 Appendix C.1 mismatch (mode=%d)\n", mode);
            return -1;
        }
    }

    /* Random cross-verification: AES-NI vs Bitsliced C99 on key schedule, x4 ECB, and CTR PRG */
    const size_t prg_lens[] = { 1, 15, 16, 17, 63, 64, 65, 91, 256 };
    for (int t = 0; t < 100; t++) {
        uint8_t key[16], iv[16], blks[64];
        fill_rand(key, 16);
        fill_rand(iv, 16);
        fill_rand(blks, 64);

        aes128_ctx ctx_port, ctx_hw;
        uint8_t out_port[64], out_hw[64];
        uint8_t prg_port[256], prg_hw[256];

        polaron_cpu_set_override(0U, 1);
        aes128_init(&ctx_port, key);
        aes128_ecb_encrypt_x4(&ctx_port, out_port, blks);

        /* Verify x4 matches 4 individual ECB calls */
        for (int k = 0; k < 4; k++) {
            uint8_t single[16];
            aes128_ecb_encrypt(&ctx_port, single, blks + k * 16);
            if (memcmp(single, out_port + k * 16, 16) != 0) {
                fprintf(stderr, "FAIL: AES-128 x4 != 1x portable\n");
                return -1;
            }
        }

        if (hw & POLARON_CPU_AES) {
            polaron_cpu_set_override(hw, 1);
            aes128_init(&ctx_hw, key);
            if (memcmp(&ctx_hw, &ctx_port, sizeof(aes128_ctx)) != 0) {
                fprintf(stderr, "FAIL: AES-128 round keys AES-NI != bitsliced C99\n");
                return -1;
            }
            aes128_ecb_encrypt_x4(&ctx_hw, out_hw, blks);
            if (memcmp(out_hw, out_port, 64) != 0) {
                fprintf(stderr, "FAIL: AES-128 x4 AES-NI != bitsliced C99\n");
                return -1;
            }
            if (t < (int)(sizeof(prg_lens) / sizeof(prg_lens[0]))) {
                size_t L = prg_lens[t];
                polaron_cpu_set_override(0U, 1);
                aes128_ctr_prg(&ctx_port, iv, prg_port, L);
                polaron_cpu_set_override(hw, 1);
                aes128_ctr_prg(&ctx_hw, iv, prg_hw, L);
                if (memcmp(prg_port, prg_hw, L) != 0) {
                    fprintf(stderr, "FAIL: AES-128 CTR PRG mismatch at len=%zu\n", L);
                    return -1;
                }
            }
        }
    }
    polaron_cpu_set_override(0, 0);

    /* Benchmark AES-128-CTR PRG (4 KB x 2,000 = 8 MB) */
    uint8_t buf[4096], iv[16] = {0};
    aes128_ctx ctx;
    aes128_init(&ctx, key_b);
    const int I = 2000;

    polaron_cpu_set_override(0U, 1);
    double t0 = now_ms();
    for (int i = 0; i < I; i++) aes128_ctr_prg(&ctx, iv, buf, sizeof(buf));
    double mbps_port = ((double)I * sizeof(buf) / (1024.0 * 1024.0)) / ((now_ms() - t0) / 1000.0);

    polaron_cpu_set_override(0, 0);
    double mbps_hw = mbps_port;
    if (hw & POLARON_CPU_AES) {
        t0 = now_ms();
        for (int i = 0; i < I; i++) aes128_ctr_prg(&ctx, iv, buf, sizeof(buf));
        mbps_hw = ((double)I * sizeof(buf) / (1024.0 * 1024.0)) / ((now_ms() - t0) / 1000.0);
    }

    printf("  [PASS] AES-128 FIPS-197 (App B & C.1) + AES-NI == Bitsliced C99 (100 random trials)\n");
    if (hw & POLARON_CPU_AES) {
        printf("         AES-128-CTR PRG: Bitsliced C99 %.1f MB/s | AES-NI %.1f MB/s (%.1fx)\n",
               mbps_port, mbps_hw, mbps_hw / mbps_port);
    } else {
        printf("         AES-128-CTR PRG: Bitsliced C99 %.1f MB/s | AES-NI: N/A (portable build)\n", mbps_port);
    }
    return 0;
}

/* =========================================================================
 * [4] Constant-Time GF(2^136) (PCLMULQDQ vs Portable C99 + Field Axioms)
 * ========================================================================= */
static int gf136_eq(gf2_136 a, gf2_136 b) {
    return (a.lo == b.lo) && (a.mid == b.mid) && ((a.hi & 0xFFULL) == (b.hi & 0xFFULL));
}

static int test_gf2_136(uint32_t hw) {
    /* Verify X^136 = X * X^135 == X^5 + X^3 + X^2 + 1 = 0x2D */
    gf2_136 x     = { 2ULL, 0ULL, 0ULL };
    gf2_136 x135  = { 0ULL, 0ULL, 0x80ULL };
    gf2_136 red   = { 0x2DULL, 0ULL, 0ULL };
    gf2_136 one   = { 1ULL, 0ULL, 0ULL };

    for (int mode = 0; mode < 2; mode++) {
        if (mode == 1 && !(hw & POLARON_CPU_PCLMUL)) continue;
        polaron_cpu_set_override(mode == 0 ? 0U : hw, 1);

        if (!gf136_eq(gf2_136_mul(x, x135), red)) {
            fprintf(stderr, "FAIL: GF(2^136) X * X^135 != X^5+X^3+X^2+1 (mode=%d)\n", mode);
            return -1;
        }
        if (!gf136_eq(gf2_136_mul(one, x135), x135)) {
            fprintf(stderr, "FAIL: GF(2^136) multiplicative identity failed (mode=%d)\n", mode);
            return -1;
        }

        /* Frobenius automorphism: a^(2^136) == a for random elements */
        for (int t = 0; t < 20; t++) {
            gf2_136 a = rand_gf136();
            gf2_136 b = rand_gf136();
            gf2_136 c = rand_gf136();

            if (!gf136_eq(gf2_136_mul(a, b), gf2_136_mul(b, a))) {
                fprintf(stderr, "FAIL: GF(2^136) commutativity failed (mode=%d)\n", mode);
                return -1;
            }
            if (!gf136_eq(gf2_136_mul(gf2_136_mul(a, b), c), gf2_136_mul(a, gf2_136_mul(b, c)))) {
                fprintf(stderr, "FAIL: GF(2^136) associativity failed (mode=%d)\n", mode);
                return -1;
            }
            if (!gf136_eq(gf2_136_mul(a, gf2_136_add(b, c)),
                          gf2_136_add(gf2_136_mul(a, b), gf2_136_mul(a, c)))) {
                fprintf(stderr, "FAIL: GF(2^136) distributivity failed (mode=%d)\n", mode);
                return -1;
            }
            if (!gf136_eq(gf2_136_sq(a), gf2_136_mul(a, a))) {
                fprintf(stderr, "FAIL: GF(2^136) sq(a) != mul(a, a) (mode=%d)\n", mode);
                return -1;
            }

            gf2_136 f = a;
            for (int s = 0; s < 136; s++) f = gf2_136_sq(f);
            if (!gf136_eq(f, a)) {
                fprintf(stderr, "FAIL: GF(2^136) Frobenius a^(2^136) != a (mode=%d)\n", mode);
                return -1;
            }
        }
    }

    /* Cross-verify PCLMULQDQ == Portable C99 on 2,000 random elements + batch + inner_prod */
    static gf2_136 va[2048], vb[2048], out_port[2048], out_hw[2048];
    for (size_t i = 0; i < 2048; i++) {
        va[i] = rand_gf136();
        vb[i] = rand_gf136();
    }

    polaron_cpu_set_override(0U, 1);
    gf2_136_mul_batch(out_port, va, vb, 2048);
    gf2_136 ip_port = gf2_136_inner_prod(va, vb, 2048);

    /* Verify inner_prod equals XOR of batch products */
    gf2_136 ip_check = { 0, 0, 0 };
    for (size_t i = 0; i < 2048; i++) ip_check = gf2_136_add(ip_check, out_port[i]);
    if (!gf136_eq(ip_port, ip_check)) {
        fprintf(stderr, "FAIL: GF(2^136) inner_prod != sum of batch products\n");
        return -1;
    }

    if (hw & POLARON_CPU_PCLMUL) {
        polaron_cpu_set_override(hw, 1);
        gf2_136_mul_batch(out_hw, va, vb, 2048);
        gf2_136 ip_hw = gf2_136_inner_prod(va, vb, 2048);
        for (size_t i = 0; i < 2048; i++) {
            if (!gf136_eq(out_hw[i], out_port[i])) {
                fprintf(stderr, "FAIL: GF(2^136) PCLMULQDQ != Portable at index %zu\n", i);
                return -1;
            }
        }
        if (!gf136_eq(ip_hw, ip_port)) {
            fprintf(stderr, "FAIL: GF(2^136) inner_prod PCLMULQDQ != Portable\n");
            return -1;
        }
    }
    polaron_cpu_set_override(0, 0);

    /* Benchmark 32,640 GF(2^136) muls (16 x 2040 — Polaron-128s pair count!) */
    const int REPS = 200;
    polaron_cpu_set_override(0U, 1);
    double t0 = now_ms();
    for (int r = 0; r < REPS; r++) {
        for (int b = 0; b < 16; b++) gf2_136_mul_batch(out_port, va, vb, 2040);
    }
    double ms_port = (now_ms() - t0) / REPS;

    polaron_cpu_set_override(0, 0);
    double ms_hw = ms_port;
    if (hw & POLARON_CPU_PCLMUL) {
        t0 = now_ms();
        for (int r = 0; r < REPS; r++) {
            for (int b = 0; b < 16; b++) gf2_136_mul_batch(out_hw, va, vb, 2040);
        }
        ms_hw = (now_ms() - t0) / REPS;
    }

    printf("  [PASS] GF(2^136) axioms (Frobenius, X^136=0x2D) + PCLMULQDQ == Portable C99 (2,048 trials)\n");
    if (hw & POLARON_CPU_PCLMUL) {
        printf("         32,640 GF(2^136) muls: Portable %.3f ms | PCLMULQDQ %.3f ms (%.1fx)\n",
               ms_port, ms_hw, ms_port / ms_hw);
    } else {
        printf("         32,640 GF(2^136) muls: Portable %.3f ms | PCLMULQDQ: N/A (portable build)\n", ms_port);
    }
    return 0;
}

int main(void) {
    uint32_t hw = polaron_cpu_features();
    printf("==========================================================================\n");
    printf("libpolaron Phase 2 SIMD Primitives Verification & Microbenchmarks\n");
    printf("Detected CPU SIMD: AVX2=%s  AES-NI=%s  PCLMULQDQ=%s\n",
           (hw & POLARON_CPU_AVX2)   ? "YES" : "NO",
           (hw & POLARON_CPU_AES)    ? "YES" : "NO",
           (hw & POLARON_CPU_PCLMUL) ? "YES" : "NO");
    printf("==========================================================================\n");

    if (test_keccak_x4(hw) != 0) return 1;
    if (test_arith_f251(hw) != 0) return 1;
    if (test_aes128(hw) != 0) return 1;
    if (test_gf2_136(hw) != 0) return 1;

    printf("==========================================================================\n");
    printf("ALL SIMD & PORTABLE PRIMITIVE CROSS-VERIFICATION TESTS PASSED!\n");
    printf("==========================================================================\n");
    return 0;
}
