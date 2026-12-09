/* Freestanding stand-in for <string.h>: the two functions verify.c defines. */
#ifndef KEROSENE_STRING_H
#define KEROSENE_STRING_H
#include <stddef.h>
void *memcpy(void *d, const void *s, size_t n);
void *memset(void *d, int c, size_t n);
#endif
