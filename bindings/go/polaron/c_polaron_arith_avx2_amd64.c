/* Auto-compiled amd64 cgo SIMD wrapper for vendored polaron_arith_avx2.c */
#if defined(__clang__)
#pragma clang attribute push(__attribute__((target("avx2"))), apply_to = function)
#elif defined(__GNUC__)
#pragma GCC target("avx2")
#endif
#include "c_core/src/polaron_arith_avx2.c"
#if defined(__clang__)
#pragma clang attribute pop
#endif
