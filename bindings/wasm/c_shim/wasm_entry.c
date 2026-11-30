/*
 * Freestanding WebAssembly entrypoints & linear-memory scratch arena for libpolaron.
 *
 * Compiled with:
 *   clang --target=wasm32 -O3 -ffreestanding -fno-builtin -DPOLARON_NO_SIMD
 *
 * Zero Emscripten, zero WASI, zero libc dependencies.
 */

#include <stddef.h>
#include <stdint.h>
#include "string.h"
#include "polaron.h"

#define WASM_EXPORT(name) __attribute__((export_name(name)))

/* =========================================================================
 * Freestanding <string.h> primitives (compiled with -fno-builtin)
 * ========================================================================= */

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
    }
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        for (size_t i = 0; i < n; i++) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0; i--) d[i - 1U] = s[i - 1U];
    }
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; i++) {
        d[i] = v;
    }
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) {
            return (pa[i] < pb[i]) ? -1 : 1;
        }
    }
    return 0;
}

size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

/* =========================================================================
 * Auto-Zeroizing Bump Scratch Arena in WASM Linear Memory
 * ========================================================================= */

extern unsigned char __heap_base;
static size_t g_heap_top = 0;

static size_t heap_base_addr(void) {
    return (size_t)(uintptr_t)&__heap_base;
}

WASM_EXPORT("polaron_wasm_heap_mark")
size_t polaron_wasm_heap_mark(void) {
    if (g_heap_top == 0) {
        g_heap_top = heap_base_addr();
    }
    return g_heap_top;
}

WASM_EXPORT("polaron_wasm_alloc")
void *polaron_wasm_alloc(size_t n) {
    if (g_heap_top == 0) {
        g_heap_top = heap_base_addr();
    }
    size_t aligned = (g_heap_top + 15U) & ~(size_t)15U;
    size_t next = aligned + n;
    if (next < aligned) {
        return NULL;
    }
    size_t cur_bytes = __builtin_wasm_memory_size(0) * 65536U;
    if (next > cur_bytes) {
        size_t need_pages = ((next - cur_bytes) + 65535U) / 65536U;
        if (__builtin_wasm_memory_grow(0, need_pages) == (size_t)-1) {
            return NULL;
        }
    }
    g_heap_top = next;
    return (void *)(uintptr_t)aligned;
}

WASM_EXPORT("polaron_wasm_heap_reset")
void polaron_wasm_heap_reset(size_t mark) {
    size_t base = heap_base_addr();
    if (mark >= base && mark <= g_heap_top) {
        polaron_zeroize((void *)(uintptr_t)mark, g_heap_top - mark);
        g_heap_top = mark;
    }
}

/* =========================================================================
 * Exported Polaron ABI Wrappers (all 4 parameter sets)
 * ========================================================================= */

WASM_EXPORT("polaron128f_keygen_seed")
int wasm_polaron128f_keygen_seed(uint8_t *pk, uint8_t *sk, const uint8_t *seed) {
    return polaron128f_keygen_seed(pk, sk, seed);
}

WASM_EXPORT("polaron128f_sign_hedged")
int wasm_polaron128f_sign_hedged(
    uint8_t *sig, const uint8_t *msg, size_t msg_len,
    const uint8_t *sk, const uint8_t *opt_rand
) {
    return polaron128f_sign_hedged(sig, msg, msg_len, sk, opt_rand);
}

WASM_EXPORT("polaron128f_verify")
int wasm_polaron128f_verify(
    const uint8_t *sig, const uint8_t *msg, size_t msg_len, const uint8_t *pk
) {
    return polaron128f_verify(sig, msg, msg_len, pk);
}

WASM_EXPORT("polaron128s_keygen_seed")
int wasm_polaron128s_keygen_seed(uint8_t *pk, uint8_t *sk, const uint8_t *seed) {
    return polaron128s_keygen_seed(pk, sk, seed);
}

WASM_EXPORT("polaron128s_sign_hedged")
int wasm_polaron128s_sign_hedged(
    uint8_t *sig, const uint8_t *msg, size_t msg_len,
    const uint8_t *sk, const uint8_t *opt_rand
) {
    return polaron128s_sign_hedged(sig, msg, msg_len, sk, opt_rand);
}

WASM_EXPORT("polaron128s_verify")
int wasm_polaron128s_verify(
    const uint8_t *sig, const uint8_t *msg, size_t msg_len, const uint8_t *pk
) {
    return polaron128s_verify(sig, msg, msg_len, pk);
}

WASM_EXPORT("polaron_hybrid_128f_keygen_seed")
int wasm_polaron_hybrid_128f_keygen_seed(uint8_t *pk, uint8_t *sk, const uint8_t *seed) {
    return polaron_hybrid_128f_keygen_seed(pk, sk, seed);
}

WASM_EXPORT("polaron_hybrid_128f_sign_hedged")
int wasm_polaron_hybrid_128f_sign_hedged(
    uint8_t *sig, const uint8_t *msg, size_t msg_len,
    const uint8_t *sk, const uint8_t *opt_rand
) {
    return polaron_hybrid_128f_sign_hedged(sig, msg, msg_len, sk, opt_rand);
}

WASM_EXPORT("polaron_hybrid_128f_verify")
int wasm_polaron_hybrid_128f_verify(
    const uint8_t *sig, const uint8_t *msg, size_t msg_len, const uint8_t *pk
) {
    return polaron_hybrid_128f_verify(sig, msg, msg_len, pk);
}

WASM_EXPORT("polaron_hybrid_128s_keygen_seed")
int wasm_polaron_hybrid_128s_keygen_seed(uint8_t *pk, uint8_t *sk, const uint8_t *seed) {
    return polaron_hybrid_128s_keygen_seed(pk, sk, seed);
}

WASM_EXPORT("polaron_hybrid_128s_sign_hedged")
int wasm_polaron_hybrid_128s_sign_hedged(
    uint8_t *sig, const uint8_t *msg, size_t msg_len,
    const uint8_t *sk, const uint8_t *opt_rand
) {
    return polaron_hybrid_128s_sign_hedged(sig, msg, msg_len, sk, opt_rand);
}

WASM_EXPORT("polaron_hybrid_128s_verify")
int wasm_polaron_hybrid_128s_verify(
    const uint8_t *sig, const uint8_t *msg, size_t msg_len, const uint8_t *pk
) {
    return polaron_hybrid_128s_verify(sig, msg, msg_len, pk);
}
