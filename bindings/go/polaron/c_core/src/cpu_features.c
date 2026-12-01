/*
 * Runtime CPU SIMD feature detection for libpolaron.
 */

#include "cpu_features.h"

static uint32_t g_detected_mask = 0;
static int g_detected_init = 0;
static uint32_t g_override_mask = 0;
static int g_override_enabled = 0;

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
    if (!g_detected_init) {
        g_detected_mask = detect_hw_features();
        g_detected_init = 1;
    }
    if (g_override_enabled) {
        return g_detected_mask & g_override_mask;
    }
    return g_detected_mask;
}

void polaron_cpu_set_override(uint32_t mask, int enable) {
    g_override_mask = mask;
    g_override_enabled = enable ? 1 : 0;
}
