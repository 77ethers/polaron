/*
 * libpolaron C99 ThreadSanitizer (TSan) Concurrency & Cold-Start Race Test
 *
 * Compiles with:
 *   -std=c99 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -Wpedantic -pthread
 *
 * Design:
 *   - Deliberately does NOT call polaron_cpu_features() or any libpolaron API
 *     before spawning all 8 worker threads, guaranteeing a true COLD START race
 *     on runtime CPU feature detection and all internal execution paths.
 *   - Allocates 2 MiB stacks per worker via pthread_attr_setstacksize() so the
 *     ~600 KB Polaron-128f stack frame runs safely even under TSan instrumentation.
 *   - Releases all 8 threads simultaneously via a portable POSIX mutex+cond
 *     barrier across all 4 profiles (128f, 128s, hybrid_128f, hybrid_128s).
 *   - Verifies deterministic bit-for-bit parity between concurrent paired threads
 *     and a post-join sequential reference, plus 1-bit tamper rejection.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "polaron.h"
#include "cpu_features.h"

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TSAN_NUM_THREADS 8U
#define TSAN_ITERS       3U
#define TSAN_STACK_BYTES (2U * 1024U * 1024U)

enum tsan_profile {
    TPROF_128F        = 0,
    TPROF_128S        = 1,
    TPROF_HYBRID_128F = 2,
    TPROF_HYBRID_128S = 3,
    TPROF_COUNT       = 4
};

static const char *tprof_name(int p) {
    switch (p) {
        case TPROF_128F:        return "Polaron-128f";
        case TPROF_128S:        return "Polaron-128s";
        case TPROF_HYBRID_128F: return "Hybrid-128f";
        case TPROF_HYBRID_128S: return "Hybrid-128s";
        default:                return "Unknown";
    }
}

static size_t tprof_pk_bytes(int p) {
    switch (p) {
        case TPROF_128F:        return POLARON128F_PK_BYTES;
        case TPROF_128S:        return POLARON128S_PK_BYTES;
        case TPROF_HYBRID_128F: return POLARON_HYBRID_128F_PK_BYTES;
        case TPROF_HYBRID_128S: return POLARON_HYBRID_128S_PK_BYTES;
        default:                return 0U;
    }
}

static size_t tprof_sig_bytes(int p) {
    switch (p) {
        case TPROF_128F:        return POLARON128F_SIG_BYTES;
        case TPROF_128S:        return POLARON128S_SIG_BYTES;
        case TPROF_HYBRID_128F: return POLARON_HYBRID_128F_SIG_BYTES;
        case TPROF_HYBRID_128S: return POLARON_HYBRID_128S_SIG_BYTES;
        default:                return 0U;
    }
}

static int tprof_keygen(int p, uint8_t *pk, uint8_t *sk, const uint8_t *seed) {
    switch (p) {
        case TPROF_128F:        return polaron128f_keygen_seed(pk, sk, seed);
        case TPROF_128S:        return polaron128s_keygen_seed(pk, sk, seed);
        case TPROF_HYBRID_128F: return polaron_hybrid_128f_keygen_seed(pk, sk, seed);
        case TPROF_HYBRID_128S: return polaron_hybrid_128s_keygen_seed(pk, sk, seed);
        default:                return -1;
    }
}

static int tprof_sign(int p, uint8_t *sig, const uint8_t *msg, size_t msg_len,
                      const uint8_t *sk, const uint8_t *opt_rand) {
    switch (p) {
        case TPROF_128F:        return polaron128f_sign_hedged(sig, msg, msg_len, sk, opt_rand);
        case TPROF_128S:        return polaron128s_sign_hedged(sig, msg, msg_len, sk, opt_rand);
        case TPROF_HYBRID_128F: return polaron_hybrid_128f_sign_hedged(sig, msg, msg_len, sk, opt_rand);
        case TPROF_HYBRID_128S: return polaron_hybrid_128s_sign_hedged(sig, msg, msg_len, sk, opt_rand);
        default:                return -1;
    }
}

static int tprof_verify(int p, const uint8_t *sig, const uint8_t *msg, size_t msg_len,
                        const uint8_t *pk) {
    switch (p) {
        case TPROF_128F:        return polaron128f_verify(sig, msg, msg_len, pk);
        case TPROF_128S:        return polaron128s_verify(sig, msg, msg_len, pk);
        case TPROF_HYBRID_128F: return polaron_hybrid_128f_verify(sig, msg, msg_len, pk);
        case TPROF_HYBRID_128S: return polaron_hybrid_128s_verify(sig, msg, msg_len, pk);
        default:                return -1;
    }
}

/* Portable POSIX barrier (works on Linux and macOS, 100% TSan-clean) */
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    unsigned int    count;
    unsigned int    arrived;
    unsigned int    phase;
} start_barrier_t;

static int barrier_init(start_barrier_t *b, unsigned int count) {
    if (pthread_mutex_init(&b->mu, NULL) != 0) return -1;
    if (pthread_cond_init(&b->cv, NULL) != 0) {
        pthread_mutex_destroy(&b->mu);
        return -1;
    }
    b->count   = count;
    b->arrived = 0U;
    b->phase   = 0U;
    return 0;
}

static void barrier_wait(start_barrier_t *b) {
    pthread_mutex_lock(&b->mu);
    unsigned int my_phase = b->phase;
    b->arrived++;
    if (b->arrived == b->count) {
        b->arrived = 0U;
        b->phase++;
        pthread_cond_broadcast(&b->cv);
    } else {
        while (b->phase == my_phase) {
            pthread_cond_wait(&b->cv, &b->mu);
        }
    }
    pthread_mutex_unlock(&b->mu);
}

static void barrier_destroy(start_barrier_t *b) {
    pthread_cond_destroy(&b->cv);
    pthread_mutex_destroy(&b->mu);
}

/* Deterministic test vector input generator (no shared state, thread-safe) */
static void fill_deterministic_inputs(
    int prof,
    unsigned int iter,
    uint8_t seed[32],
    uint8_t opt_rand[32],
    uint8_t msg[192],
    size_t *msg_len_out
) {
    uint64_t s = 0x9E3779B97F4A7C15ULL
               ^ ((uint64_t)(unsigned int)prof << 32)
               ^ ((uint64_t)iter * 0xBF58476D1CE4E5B9ULL);
    if (s == 0ULL) s = 1ULL;

    for (size_t i = 0; i < 32U; i++) {
        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
        seed[i] = (uint8_t)((s * 0x2545F4914F6CDD1DULL) >> 56);
    }
    for (size_t i = 0; i < 32U; i++) {
        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
        opt_rand[i] = (uint8_t)((s * 0x2545F4914F6CDD1DULL) >> 56);
    }
    size_t len = (iter == 0U) ? 0U : (size_t)(37U + iter * 59U);
    for (size_t i = 0; i < len; i++) {
        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
        msg[i] = (uint8_t)((s * 0x2545F4914F6CDD1DULL) >> 56);
    }
    *msg_len_out = len;
}

typedef struct {
    unsigned int     tid;
    start_barrier_t *barrier;
    int              status;
    uint8_t          pks[TSAN_ITERS][POLARON_HYBRID_128F_PK_BYTES];
    uint8_t          sigs[TSAN_ITERS][POLARON_HYBRID_128F_SIG_BYTES];
} worker_ctx_t;

static int run_single_cycle(
    int prof,
    unsigned int iter,
    uint8_t *pk_out,
    uint8_t *sig_out
) {
    uint8_t seed[32], opt_rand[32], msg[192], sk[32];
    size_t msg_len = 0U;
    fill_deterministic_inputs(prof, iter, seed, opt_rand, msg, &msg_len);

    const uint8_t *msg_ptr = (msg_len == 0U) ? NULL : msg;
    size_t pk_len  = tprof_pk_bytes(prof);
    size_t sig_len = tprof_sig_bytes(prof);

    if (tprof_keygen(prof, pk_out, sk, seed) != 0) {
        return -1;
    }
    if (tprof_sign(prof, sig_out, msg_ptr, msg_len, sk, opt_rand) != 0) {
        return -2;
    }
    if (tprof_verify(prof, sig_out, msg_ptr, msg_len, pk_out) != 0) {
        return -3;
    }

    /* 1-bit tamper in signature MUST reject */
    uint8_t bad_sig[POLARON_HYBRID_128F_SIG_BYTES];
    memcpy(bad_sig, sig_out, sig_len);
    size_t tamper_off = (sig_len / 2U) + (size_t)iter * 17U;
    bad_sig[tamper_off] ^= 0x01U;
    if (tprof_verify(prof, bad_sig, msg_ptr, msg_len, pk_out) != -1) {
        return -4;
    }

    /* 1-bit tamper in public key MUST reject */
    uint8_t bad_pk[POLARON_HYBRID_128F_PK_BYTES];
    memcpy(bad_pk, pk_out, pk_len);
    bad_pk[iter % pk_len] ^= 0x01U;
    if (tprof_verify(prof, sig_out, msg_ptr, msg_len, bad_pk) != -1) {
        return -5;
    }

    polaron_zeroize(sk, sizeof(sk));
    return 0;
}

static void *tsan_worker(void *arg) {
    worker_ctx_t *ctx = (worker_ctx_t *)arg;
    int primary_prof   = (int)(ctx->tid % TPROF_COUNT);
    int secondary_prof = (int)((ctx->tid + 1U) % TPROF_COUNT);

    /* Synchronize all 8 threads so every thread hits COLD libpolaron simultaneously! */
    barrier_wait(ctx->barrier);

    for (unsigned int it = 0; it < TSAN_ITERS; it++) {
        int rc = run_single_cycle(primary_prof, it, ctx->pks[it], ctx->sigs[it]);
        if (rc != 0) {
            ctx->status = rc;
            return NULL;
        }
    }

    /* Cross-profile concurrent round */
    uint8_t tmp_pk[POLARON_HYBRID_128F_PK_BYTES];
    uint8_t tmp_sig[POLARON_HYBRID_128F_SIG_BYTES];
    int rc2 = run_single_cycle(secondary_prof, ctx->tid, tmp_pk, tmp_sig);
    if (rc2 != 0) {
        ctx->status = rc2 - 10;
        return NULL;
    }

    ctx->status = 0;
    return NULL;
}

int main(void) {
    /* IMPORTANT: Do NOT call polaron_cpu_features() or any libpolaron function
     * before launching threads — we deliberately test COLD START thread safety! */
    printf("==========================================================================\n");
    printf("libpolaron C99 TSan Cold-Start Concurrency Test (%u threads, 2 MiB stacks)\n",
           TSAN_NUM_THREADS);
    printf("==========================================================================\n");

    start_barrier_t barrier;
    if (barrier_init(&barrier, TSAN_NUM_THREADS) != 0) {
        fprintf(stderr, "FAIL: barrier_init failed\n");
        return 1;
    }

    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0 ||
        pthread_attr_setstacksize(&attr, TSAN_STACK_BYTES) != 0) {
        fprintf(stderr, "FAIL: pthread_attr_setstacksize(2 MiB) failed\n");
        barrier_destroy(&barrier);
        return 1;
    }

    worker_ctx_t *ctxs = (worker_ctx_t *)calloc(TSAN_NUM_THREADS, sizeof(worker_ctx_t));
    pthread_t threads[TSAN_NUM_THREADS];
    if (!ctxs) {
        fprintf(stderr, "FAIL: calloc worker contexts failed\n");
        pthread_attr_destroy(&attr);
        barrier_destroy(&barrier);
        return 1;
    }

    for (unsigned int t = 0; t < TSAN_NUM_THREADS; t++) {
        ctxs[t].tid     = t;
        ctxs[t].barrier = &barrier;
        ctxs[t].status  = -99;
        if (pthread_create(&threads[t], &attr, tsan_worker, &ctxs[t]) != 0) {
            fprintf(stderr, "FAIL: pthread_create failed for thread %u\n", t);
            free(ctxs);
            pthread_attr_destroy(&attr);
            barrier_destroy(&barrier);
            return 1;
        }
    }

    for (unsigned int t = 0; t < TSAN_NUM_THREADS; t++) {
        pthread_join(threads[t], NULL);
    }

    pthread_attr_destroy(&attr);
    barrier_destroy(&barrier);

    int failed = 0;
    for (unsigned int t = 0; t < TSAN_NUM_THREADS; t++) {
        if (ctxs[t].status != 0) {
            fprintf(stderr, "FAIL: thread %u (%s) returned error %d\n",
                    t, tprof_name((int)(t % TPROF_COUNT)), ctxs[t].status);
            failed = 1;
        }
    }

    /* Verify deterministic bit-identical parity between concurrent thread pairs
     * AND against a warm sequential reference across all 4 profiles. */
    if (!failed) {
        for (int p = 0; p < TPROF_COUNT; p++) {
            size_t pk_len  = tprof_pk_bytes(p);
            size_t sig_len = tprof_sig_bytes(p);
            unsigned int t0 = (unsigned int)p;
            unsigned int t1 = (unsigned int)p + TPROF_COUNT;

            for (unsigned int it = 0; it < TSAN_ITERS; it++) {
                if (memcmp(ctxs[t0].pks[it], ctxs[t1].pks[it], pk_len) != 0 ||
                    memcmp(ctxs[t0].sigs[it], ctxs[t1].sigs[it], sig_len) != 0) {
                    fprintf(stderr, "FAIL: concurrent pair mismatch for %s iter %u\n",
                            tprof_name(p), it);
                    failed = 1;
                }

                uint8_t ref_pk[POLARON_HYBRID_128F_PK_BYTES];
                uint8_t ref_sig[POLARON_HYBRID_128F_SIG_BYTES];
                if (run_single_cycle(p, it, ref_pk, ref_sig) != 0 ||
                    memcmp(ctxs[t0].pks[it], ref_pk, pk_len) != 0 ||
                    memcmp(ctxs[t0].sigs[it], ref_sig, sig_len) != 0) {
                    fprintf(stderr, "FAIL: parallel != sequential reference for %s iter %u\n",
                            tprof_name(p), it);
                    failed = 1;
                }
            }
        }
    }

    free(ctxs);

    uint32_t hw = polaron_cpu_features();
    if (!failed) {
        printf("  [PASS] All 8 cold-start threads completed cleanly (AVX2=%s AES-NI=%s PCLMUL=%s)\n",
               (hw & POLARON_CPU_AVX2)   ? "YES" : "NO",
               (hw & POLARON_CPU_AES)    ? "YES" : "NO",
               (hw & POLARON_CPU_PCLMUL) ? "YES" : "NO");
        printf("  [PASS] Concurrent paired outputs == warm sequential reference across all 4 profiles\n");
        printf("==========================================================================\n");
        return 0;
    }

    return 1;
}
