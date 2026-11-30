/*
 * libpolaron Welch's t-Test (dudect-style) Statistical Timing Side-Channel Suite.
 *
 * Implements the constant-time leakage detection methodology of:
 *   Reparaz, Balasch, Verbauwhede — "Dude, is my code constant time?" (CHES 2017)
 *
 * For each cryptographic primitive and signature operation:
 *   1. Randomly interleaves Class 0 (fixed adversarial input, e.g. all-zero key or
 *      zero-rejection block) and Class 1 (random high-entropy / high-rejection input).
 *   2. Measures serialized hardware CPU cycles (`lfence; rdtsc` / `cntvct_el0`).
 *   3. Computes Welch's t-statistic across 10 percentile crops (filtering OS
 *      preemption noise) using numerically stable Welford online variance.
 *   4. Flags definite leakage if |t| > 10.0; if 4.5 < |t| <= 10.0, performs an
 *      automatic 2x-sample confirmation run to rule out cloud VM jitter.
 *
 * Zero external dependencies; strict ISO C99 (-Wall -Wextra -Werror -Wpedantic).
 * Usage:
 *   ./tests/test_dudect              # default balanced sample counts (~5-10s)
 *   ./tests/test_dudect --quick      # fast CI sample counts (~3-5s)
 *   ./tests/test_dudect --thorough   # deep local audit (~30s)
 *   ./tests/test_dudect --selftest   # verify detector catches deliberate leak
 */

#define _POSIX_C_SOURCE 200809L

#include "polaron.h"
#include "cpu_features.h"
#include "aes128.h"
#include "gf2_136.h"
#include "polaron_arith.h"
#include "ed25519.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * Serialized Hardware Cycle Counter & Deterministic PRNG
 * ========================================================================= */

static inline uint64_t cpucycles_start(void) {
#if (defined(__x86_64__) || defined(__amd64__)) && (defined(__GNUC__) || defined(__clang__))
    uint32_t lo, hi;
    __asm__ volatile("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | (uint64_t)lo;
#elif defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
    uint64_t val;
    __asm__ volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(val) :: "memory");
    return val;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static inline uint64_t cpucycles_end(void) {
#if (defined(__x86_64__) || defined(__amd64__)) && (defined(__GNUC__) || defined(__clang__))
    uint32_t lo, hi;
    __asm__ volatile("lfence\n\trdtsc\n\tlfence" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | (uint64_t)lo;
#elif defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
    uint64_t val;
    __asm__ volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(val) :: "memory");
    return val;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;

static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * 2685821657736338717ULL;
}

static void rand_bytes(uint8_t *buf, size_t len) {
    size_t i = 0;
    while (i + 8U <= len) {
        uint64_t v = xorshift64();
        memcpy(buf + i, &v, 8);
        i += 8U;
    }
    if (i < len) {
        uint64_t v = xorshift64();
        memcpy(buf + i, &v, len - i);
    }
}

/* =========================================================================
 * Welford Online Welch's t-Test with dudect Percentile Cropping
 * ========================================================================= */

typedef struct {
    double mean[2];
    double m2[2];
    double n[2];
} ttest_ctx;

static void ttest_init(ttest_ctx *ctx) {
    memset(ctx, 0, sizeof(*ctx));
}

static void ttest_push(ttest_ctx *ctx, double x, uint8_t cls) {
    ctx->n[cls] += 1.0;
    double delta = x - ctx->mean[cls];
    ctx->mean[cls] += delta / ctx->n[cls];
    ctx->m2[cls] += delta * (x - ctx->mean[cls]);
}

static double ttest_compute(const ttest_ctx *ctx) {
    if (ctx->n[0] < 30.0 || ctx->n[1] < 30.0) return 0.0;
    double var0 = ctx->m2[0] / (ctx->n[0] - 1.0);
    double var1 = ctx->m2[1] / (ctx->n[1] - 1.0);
    double denom = sqrt(var0 / ctx->n[0] + var1 / ctx->n[1]);
    if (denom <= 1e-12) return 0.0;
    return (ctx->mean[0] - ctx->mean[1]) / denom;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

#define NUM_CROPS 10

typedef struct {
    double max_abs_t;
    double raw_t;
    double med_cycles[2];
    size_t n_samples;
} dudect_result;

static volatile uint8_t g_sink = 0;

typedef void (*dudect_prep_fn)(uint8_t *in_slot, uint8_t cls);
typedef void (*dudect_op_fn)(const uint8_t *in_slot, uint8_t *work_buf);

static dudect_result run_dudect_once(
    dudect_prep_fn prep,
    dudect_op_fn op,
    size_t n_samples,
    size_t in_stride,
    size_t work_size
) {
    uint64_t *ticks  = (uint64_t *)malloc(n_samples * sizeof(uint64_t));
    uint64_t *sorted = (uint64_t *)malloc(n_samples * sizeof(uint64_t));
    uint8_t  *cls    = (uint8_t *)malloc(n_samples);
    uint8_t  *inputs = (uint8_t *)malloc(n_samples * in_stride);
    uint8_t  *work   = (uint8_t *)malloc(work_size);

    /* Pre-generate all randomized Class 0 / Class 1 inputs BEFORE timing. */
    for (size_t i = 0; i < n_samples; i++) {
        uint8_t c = (uint8_t)(xorshift64() & 1U);
        cls[i] = c;
        prep(inputs + i * in_stride, c);
    }

    /* Warmup */
    size_t warmup = (n_samples / 10U < 40U) ? (n_samples / 10U) : 40U;
    if (warmup < 4U) warmup = 4U;
    for (size_t i = 0; i < warmup; i++) {
        op(inputs + (i % n_samples) * in_stride, work);
    }

    /* Interleaved randomized measurement: ONLY `op()` executes inside [t0, t1]. */
    for (size_t i = 0; i < n_samples; i++) {
        const uint8_t *in_ptr = inputs + i * in_stride;
        uint64_t t0 = cpucycles_start();
        op(in_ptr, work);
        uint64_t t1 = cpucycles_end();
        ticks[i] = (t1 >= t0) ? (t1 - t0) : 0ULL;
    }

    memcpy(sorted, ticks, n_samples * sizeof(uint64_t));
    qsort(sorted, n_samples, sizeof(uint64_t), cmp_u64);

    /* Exponential percentile thresholds (50% .. 99%) */
    static const double pcts[NUM_CROPS] = {
        0.50, 0.60, 0.70, 0.80, 0.85, 0.90, 0.95, 0.97, 0.98, 0.99
    };
    uint64_t cutoffs[NUM_CROPS];
    for (int p = 0; p < NUM_CROPS; p++) {
        size_t idx = (size_t)(pcts[p] * (double)(n_samples - 1U));
        cutoffs[p] = sorted[idx];
    }

    ttest_ctx raw_ctx;
    ttest_ctx crop_ctx[NUM_CROPS];
    ttest_init(&raw_ctx);
    for (int p = 0; p < NUM_CROPS; p++) ttest_init(&crop_ctx[p]);

    /* Skip first few samples (residual cold-cache effects) */
    size_t skip = (n_samples > 100U) ? 10U : 2U;
    for (size_t i = skip; i < n_samples; i++) {
        uint64_t dt = ticks[i];
        if (dt <= cutoffs[NUM_CROPS - 1]) {
            ttest_push(&raw_ctx, (double)dt, cls[i]);
        }
        for (int p = 0; p < NUM_CROPS; p++) {
            if (dt <= cutoffs[p]) {
                ttest_push(&crop_ctx[p], (double)dt, cls[i]);
            }
        }
    }

    dudect_result res;
    res.n_samples = n_samples;
    res.raw_t = ttest_compute(&raw_ctx);
    res.max_abs_t = fabs(res.raw_t);
    res.med_cycles[0] = raw_ctx.mean[0];
    res.med_cycles[1] = raw_ctx.mean[1];

    for (int p = 0; p < NUM_CROPS; p++) {
        double tv = fabs(ttest_compute(&crop_ctx[p]));
        if (tv > res.max_abs_t) res.max_abs_t = tv;
    }

    free(ticks);
    free(sorted);
    free(cls);
    free(inputs);
    free(work);
    return res;
}

/* =========================================================================
 * Target Operations Under Test (Class 0 = Fixed Adversarial, Class 1 = Random)
 * ========================================================================= */

static void prep_zero_vs_rand80(uint8_t *slot, uint8_t cls) {
    if (cls == 0) memset(slot, 0x00, 80);
    else          rand_bytes(slot, 80);
}

static void op_aes128(const uint8_t *in, uint8_t *work) {
    uint8_t pt[64], ct[64];
    memcpy(pt, in + 16, 64);
    aes128_ctx ctx;
    aes128_init(&ctx, in);
    for (int r = 0; r < 8; r++) {
        aes128_ecb_encrypt_x4(&ctx, ct, pt);
        memcpy(pt, ct, 64);
    }
    g_sink ^= ct[0];
    (void)work;
}

static void prep_zero_vs_rand34(uint8_t *slot, uint8_t cls) {
    if (cls == 0) memset(slot, 0x00, 34);
    else          rand_bytes(slot, 34);
}

static void op_gf2_136(const uint8_t *in, uint8_t *work) {
    gf2_136 a = gf2_136_from_bytes(in);
    gf2_136 b = gf2_136_from_bytes(in + 17);
    gf2_136 acc = a;
    for (int r = 0; r < 128; r++) {
        acc = gf2_136_mul(acc, b);
    }
    g_sink ^= (uint8_t)acc.lo;
    (void)work;
}

static void prep_compact_lt251(uint8_t *slot, uint8_t cls) {
    if (cls == 0) {
        /* 0 rejections: every byte < 251 */
        for (size_t i = 0; i < 136U; i++) slot[i] = (uint8_t)(i % 250U);
    } else {
        /* 30 rejections (>= 251) scattered across the 136-byte block */
        for (size_t i = 0; i < 136U; i++) {
            slot[i] = ((i % 4U) == 0 && i < 120U) ? (uint8_t)(251U + (i & 3U)) : (uint8_t)(i % 250U);
        }
    }
}

static void op_compact_lt251(const uint8_t *in, uint8_t *work) {
    uint8_t blk[136], out[91];
    memcpy(blk, in, 136);
    size_t n_ok = 0;
    for (int r = 0; r < 16; r++) {
        n_ok += polaron_compact_lt251_136(out, 91U, blk);
        blk[1] = (uint8_t)(out[0] & 0x7FU);
    }
    g_sink ^= (uint8_t)(out[90] ^ (uint8_t)n_ok);
    (void)work;
}

static void prep_seed64(uint8_t *slot, uint8_t cls) {
    if (cls == 0) memset(slot, 0x00, 64);
    else          rand_bytes(slot, 64);
}

static void op_ed25519_sign(const uint8_t *in, uint8_t *work) {
    static const uint8_t msg[32] = { 0x42 };
    uint8_t pk[32], sig[64];
    ed25519_keygen_seed(pk, in);
    ed25519_sign(sig, msg, sizeof(msg), in, pk);
    g_sink ^= sig[63];
    (void)work;
}

static void op_polaron128s_keygen(const uint8_t *in, uint8_t *work) {
    uint8_t sk[POLARON128S_SK_BYTES], pk[POLARON128S_PK_BYTES];
    polaron128s_keygen_seed(pk, sk, in);
    g_sink ^= pk[63];
    (void)work;
}

static void op_polaron128s_sign(const uint8_t *in, uint8_t *work) {
    static const uint8_t msg[32] = { 0x55 };
    polaron128s_sign_hedged(work, msg, sizeof(msg), in, in + 32);
    g_sink ^= work[POLARON128S_SIG_BYTES - 1U];
}

static void op_polaron128f_keygen(const uint8_t *in, uint8_t *work) {
    uint8_t sk[POLARON128F_SK_BYTES], pk[POLARON128F_PK_BYTES];
    polaron128f_keygen_seed(pk, sk, in);
    g_sink ^= pk[87];
    (void)work;
}

static void op_polaron128f_sign(const uint8_t *in, uint8_t *work) {
    static const uint8_t msg[32] = { 0x77 };
    polaron128f_sign_hedged(work, msg, sizeof(msg), in, in + 32);
    g_sink ^= work[POLARON128F_SIG_BYTES - 1U];
}

static void op_hybrid_128s_sign(const uint8_t *in, uint8_t *work) {
    static const uint8_t msg[32] = { 0x99 };
    polaron_hybrid_128s_sign_hedged(work, msg, sizeof(msg), in, in + 32);
    g_sink ^= work[POLARON_HYBRID_128S_SIG_BYTES - 1U];
}

/* Deliberate non-constant-time test function for --selftest validation. */
static void prep_selftest(uint8_t *slot, uint8_t cls) {
    slot[0] = cls;
}

static void op_leaky_selftest(const uint8_t *in, uint8_t *work) {
    volatile uint64_t acc = 1;
    uint32_t reps = (in[0] == 0) ? 50U : 250U;
    for (uint32_t i = 0; i < reps; i++) {
        acc = acc * 6364136223846793005ULL + 1ULL;
    }
    g_sink ^= (uint8_t)acc;
    (void)work;
}

/* =========================================================================
 * Test Harness Driver
 * ========================================================================= */

static int check_case(
    const char *name,
    dudect_prep_fn prep,
    dudect_op_fn op,
    size_t n_samples,
    size_t in_stride,
    size_t work_size
) {
    const double T_WARN = 4.5;
    const double T_FAIL = 10.0;

    dudect_result r = run_dudect_once(prep, op, n_samples, in_stride, work_size);
    if (r.max_abs_t <= T_WARN) {
        printf("  [PASS] %-34s | n=%5zu | max|t|=%5.2f | mean=%.0f vs %.0f cyc\n",
               name, r.n_samples, r.max_abs_t, r.med_cycles[0], r.med_cycles[1]);
        return 0;
    }
    if (r.max_abs_t > T_FAIL) {
        fprintf(stderr, "  [FAIL] %-34s | n=%5zu | max|t|=%6.2f (> %.1f definite leak!)\n",
                name, r.n_samples, r.max_abs_t, T_FAIL);
        return -1;
    }

    /* Borderline (4.5 < |t| <= 10.0): confirm with 2x samples to rule out VM jitter */
    dudect_result r2 = run_dudect_once(prep, op, n_samples * 2U, in_stride, work_size);
    if (r2.max_abs_t <= T_WARN) {
        printf("  [PASS] %-34s | n=%5zu | max|t|=%5.2f (confirmed; initial %.2f)\n",
               name, r2.n_samples, r2.max_abs_t, r.max_abs_t);
        return 0;
    }
    fprintf(stderr, "  [FAIL] %-34s | n=%5zu | max|t|=%6.2f (confirmed leak > %.1f!)\n",
            name, r2.n_samples, r2.max_abs_t, T_WARN);
    return -1;
}

int main(int argc, char **argv) {
    int quick = 0, thorough = 0, selftest = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--quick") == 0) quick = 1;
        else if (strcmp(argv[i], "--thorough") == 0) thorough = 1;
        else if (strcmp(argv[i], "--selftest") == 0) selftest = 1;
    }

    if (selftest) {
        dudect_result r = run_dudect_once(prep_selftest, op_leaky_selftest, 2000U, 1U, 64U);
        printf("dudect leak-detector selftest: max|t| = %.2f (expected >> 10.0)\n", r.max_abs_t);
        return (r.max_abs_t > 10.0) ? 0 : 1;
    }

    const size_t n_fast   = thorough ? 20000U : (quick ? 4000U : 8000U);
    const size_t n_med    = thorough ? 2000U  : (quick ? 400U  : 800U);
    const size_t n_scheme = thorough ? 800U   : (quick ? 200U  : 400U);

    uint32_t hw = polaron_cpu_features();
    int has_simd = (hw & (POLARON_CPU_AVX2 | POLARON_CPU_AES | POLARON_CPU_PCLMUL)) != 0;
    const char *backend = has_simd ? "SIMD (AVX2 + AES-NI + PCLMULQDQ)" : "Portable C99";

    printf("==========================================================================\n");
    printf("libpolaron Welch's t-Test (dudect) Statistical Timing Side-Channel Suite\n");
    printf("Active Backend: %s  (threshold: |t| <= 4.5, confirm 2x <= 10.0)\n", backend);
    printf("==========================================================================\n\n");

    int failures = 0;
    printf("[1] Active Backend Primitives & Full Schemes (%s)\n", backend);
    failures += (check_case("AES-128 (4x ECB, key+pt)", prep_zero_vs_rand80, op_aes128, n_fast, 80U, 64U) != 0);
    failures += (check_case("GF(2^136) (128 muls)", prep_zero_vs_rand34, op_gf2_136, n_fast, 34U, 64U) != 0);
    failures += (check_case("F_251 Oblivious Compact (0 vs 30)", prep_compact_lt251, op_compact_lt251, n_fast, 136U, 64U) != 0);
    failures += (check_case("RFC 8032 Ed25519 KeyGen+Sign", prep_seed64, op_ed25519_sign, n_med, 64U, 64U) != 0);
    failures += (check_case("Polaron-128s KeyGen", prep_seed64, op_polaron128s_keygen, n_med, 64U, 64U) != 0);
    failures += (check_case("Polaron-128s Sign", prep_seed64, op_polaron128s_sign, n_scheme, 64U, POLARON128S_SIG_BYTES) != 0);
    failures += (check_case("Polaron-128f KeyGen", prep_seed64, op_polaron128f_keygen, n_med, 64U, 64U) != 0);
    failures += (check_case("Polaron-128f Sign", prep_seed64, op_polaron128f_sign, n_scheme, 64U, POLARON128F_SIG_BYTES) != 0);
    failures += (check_case("Hybrid Ed25519+Polaron-128s Sign", prep_seed64, op_hybrid_128s_sign, n_scheme, 64U, POLARON_HYBRID_128S_SIG_BYTES) != 0);

    if (has_simd) {
        printf("\n[2] Forced Portable C99 Fallback Primitives (Zero SIMD Intrinsics)\n");
        polaron_cpu_set_override(0U, 1);
        failures += (check_case("AES-128 Bitsliced C99", prep_zero_vs_rand80, op_aes128, n_med, 80U, 64U) != 0);
        failures += (check_case("GF(2^136) Portable C99", prep_zero_vs_rand34, op_gf2_136, n_med, 34U, 64U) != 0);
        failures += (check_case("F_251 Oblivious Compact C99", prep_compact_lt251, op_compact_lt251, n_med, 136U, 64U) != 0);
        polaron_cpu_set_override(0U, 0);
    }

    printf("\n==========================================================================\n");
    if (failures == 0) {
        printf("ALL dudect STATISTICAL TIMING CHECKS PASSED (NO TIMING LEAKAGE DETECTED)!\n");
    } else {
        printf("FAIL: %d dudect TIMING CHECK(S) EXCEEDED THRESHOLD!\n", failures);
    }
    printf("==========================================================================\n");
    return (failures == 0) ? 0 : 1;
}
