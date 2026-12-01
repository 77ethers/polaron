/* Auto-compiled amd64 cgo SIMD wrapper for vendored gf2_136_pclmul.c */
#if defined(__clang__)
#pragma clang attribute push(__attribute__((target("pclmul"))), apply_to = function)
#elif defined(__GNUC__)
#pragma GCC target("pclmul")
#endif
#include "c_core/src/gf2_136_pclmul.c"
#if defined(__clang__)
#pragma clang attribute pop
#endif
