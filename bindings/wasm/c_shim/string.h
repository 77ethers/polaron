/* Minimal freestanding <string.h> shim for wasm32-unknown-unknown (no libc). */

#ifndef POLARON_WASM_STRING_H
#define POLARON_WASM_STRING_H

#include <stddef.h>

void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);

#endif /* POLARON_WASM_STRING_H */
