/*
 * Runtime CPU SIMD feature detection for libpolaron.
 *
 * When compiled with -DPOLARON_NO_SIMD (or on non-x86_64 targets), all SIMD
 * feature bits return 0 and the library uses only portable C99 fallbacks.
 */

#ifndef POLARON_CPU_FEATURES_H
#define POLARON_CPU_FEATURES_H

#include <stdint.h>

#define POLARON_CPU_AVX2   (1U << 0)
#define POLARON_CPU_AES    (1U << 1)
#define POLARON_CPU_PCLMUL (1U << 2)

/* Returns bitmask of detected (and enabled) CPU SIMD features. */
uint32_t polaron_cpu_features(void);

/*
 * Override feature mask for self-tests / benchmarks (e.g., forcing portable
 * C99 fallback on an AVX2 host). Pass enable=0 to restore auto-detection.
 */
void polaron_cpu_set_override(uint32_t mask, int enable);

#endif /* POLARON_CPU_FEATURES_H */
