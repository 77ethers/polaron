/*
 * Runtime CPU SIMD feature detection for libpolaron.
 */

#include "cpu_features.h"

/*
 * Lock-free atomic state encoding (TSan-safe, zero pthread/OS dependency):
 *   g_detected_state:
 *     0                         -> uninitialized
 *     CPU_STATE_INITING         -> one thread is running detect_hw_features()
 *     CPU_STATE_READY | flags   -> initialized with hardware SIMD mask
 *   g_override_state:
 *     0                         -> override disabled
 *     CPU_STATE_READY | mask    -> override enabled with (mask & CPU_MASK_BITS)
 */
#define CPU_STATE_READY   0x80000000U
#define CPU_STATE_INITING 0x40000000U
#define CPU_MASK_BITS     0x3FFFFFFFU

static uint32_t g_detected_state = 0;
static uint32_t g_override_state = 0;

static uint32_t detect_hw_features(void) {
    uint32_t flags = 0;
#if !defined(POLARON_NO_SIMD) && (defined(__x86_64__) || defined(__amd64__)) && \
    (defined(__GNUC__) || defined(__clang__))
    __builtin_cpu_init();
    if (__builtin_cpu_supports("avx2")) {
        flags |= POLARON_CPU_AVX2;
    }
    if (__builtin_cpu_supports("aes")) {
        flags |= POLARON_CPU_AES;
    }
    if (__builtin_cpu_supports("pclmul")) {
        flags |= POLARON_CPU_PCLMUL;
    }
#endif
    return flags;
}

uint32_t polaron_cpu_features(void) {
    uint32_t det;
    uint32_t ov;
#if defined(__GNUC__) || defined(__clang__)
    det = __atomic_load_n(&g_detected_state, __ATOMIC_ACQUIRE);
    if ((det & CPU_STATE_READY) == 0U) {
        uint32_t expected = 0U;
        if (__atomic_compare_exchange_n(
                &g_detected_state, &expected, CPU_STATE_INITING,
                0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            uint32_t hw = detect_hw_features() & CPU_MASK_BITS;
            det = CPU_STATE_READY | hw;
            __atomic_store_n(&g_detected_state, det, __ATOMIC_RELEASE);
        } else {
            det = expected;
            while ((det & CPU_STATE_READY) == 0U) {
                det = __atomic_load_n(&g_detected_state, __ATOMIC_ACQUIRE);
            }
        }
    }
    ov = __atomic_load_n(&g_override_state, __ATOMIC_ACQUIRE);
#else
    det = g_detected_state;
    if ((det & CPU_STATE_READY) == 0U) {
        det = CPU_STATE_READY | (detect_hw_features() & CPU_MASK_BITS);
        g_detected_state = det;
    }
    ov = g_override_state;
#endif
    uint32_t detected = det & CPU_MASK_BITS;
    if ((ov & CPU_STATE_READY) != 0U) {
        return detected & (ov & CPU_MASK_BITS);
    }
    return detected;
}

void polaron_cpu_set_override(uint32_t mask, int enable) {
    uint32_t state = enable ? (CPU_STATE_READY | (mask & CPU_MASK_BITS)) : 0U;
#if defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&g_override_state, state, __ATOMIC_RELEASE);
#else
    g_override_state = state;
#endif
}
