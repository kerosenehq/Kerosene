/* Freestanding stand-in for <string.h> on wasm32-unknown-unknown.
 * Rust's compiler_builtins supplies these symbols at link time. */
#ifndef KEROSENE_PQ_STRING_H
#define KEROSENE_PQ_STRING_H
#include <stddef.h>
void *memcpy(void *d, const void *s, size_t n);
void *memmove(void *d, const void *s, size_t n);
void *memset(void *d, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
#endif
