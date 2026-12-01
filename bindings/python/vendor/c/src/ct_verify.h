/*
 * Constant-Time Compiler Barriers & Optional Valgrind ctgrind Taint Helpers.
 *
 * 1. Compiler optimization barriers (`polaron_ct_barrier_u32/u64`):
 *    Always active (zero instructions / zero runtime cost on GCC & Clang) to
 *    prevent aggressive -O3 loop-unswitching or cmov/branch folding of
 *    secret-dependent bitmasks.
 *
 * 2. Valgrind ctgrind taint annotations (`POLARON_CT_SECRET`, `POLARON_CT_DECLASSIFY`):
 *    In normal production builds (POLARON_CTGRIND undefined), these compile to
 *    no-ops with zero runtime overhead and zero external header dependencies.
 *    When built with -DPOLARON_CTGRIND (`make -C c test-ctgrind`), secret inputs
 *    are marked UNDEFINED via Valgrind Memcheck so any secret-dependent branch,
 *    conditional move, or memory address immediately fails with exit code != 0.
 *
 * Every POLARON_CT_DECLASSIFY site MUST document why the value is public.
 */

#ifndef POLARON_CT_VERIFY_H
#define POLARON_CT_VERIFY_H

#include <stdint.h>

static inline uint32_t polaron_ct_barrier_u32(uint32_t x) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(x));
    return x;
#else
    volatile uint32_t v = x;
    return v;
#endif
}

static inline uint64_t polaron_ct_barrier_u64(uint64_t x) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(x));
    return x;
#else
    volatile uint64_t v = x;
    return v;
#endif
}

#ifdef POLARON_CTGRIND
#include <valgrind/memcheck.h>

#if defined(__GNUC__) || defined(__clang__)
#define POLARON_CT_SECRET(ptr, len)     ((void)__extension__ VALGRIND_MAKE_MEM_UNDEFINED((ptr), (len)))
#define POLARON_CT_DECLASSIFY(ptr, len) ((void)__extension__ VALGRIND_MAKE_MEM_DEFINED((ptr), (len)))
#else
#define POLARON_CT_SECRET(ptr, len)     ((void)VALGRIND_MAKE_MEM_UNDEFINED((ptr), (len)))
#define POLARON_CT_DECLASSIFY(ptr, len) ((void)VALGRIND_MAKE_MEM_DEFINED((ptr), (len)))
#endif

#else /* !POLARON_CTGRIND */

#define POLARON_CT_SECRET(ptr, len)     ((void)0)
#define POLARON_CT_DECLASSIFY(ptr, len) ((void)0)

#endif /* POLARON_CTGRIND */

#endif /* POLARON_CT_VERIFY_H */
