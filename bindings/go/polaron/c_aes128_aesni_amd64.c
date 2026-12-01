/* Auto-compiled amd64 cgo SIMD wrapper for vendored aes128_aesni.c */
#if defined(__clang__)
#pragma clang attribute push(__attribute__((target("aes"))), apply_to = function)
#elif defined(__GNUC__)
#pragma GCC target("aes")
#endif
#include "c_core/src/aes128_aesni.c"
#if defined(__clang__)
#pragma clang attribute pop
#endif
