/* Kerosene's freestanding portable-C multi-level build of mlkem-native
 * (ML-KEM-768 and ML-KEM-1024) for wasm32 and host cross-verification tests. */
#ifndef KEROSENE_MLKEM_CONFIG_H
#define KEROSENE_MLKEM_CONFIG_H

#define MLK_CONFIG_NAMESPACE_PREFIX kerosene_pq_mlkem
#define MLK_CONFIG_MULTILEVEL_BUILD
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_NO_ASM

#define MLK_CONFIG_CUSTOM_ZEROIZE
#define MLK_CONFIG_CUSTOM_MEMCPY
#define MLK_CONFIG_CUSTOM_MEMSET

#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
static inline void mlk_zeroize(void *ptr, size_t len)
{
  volatile uint8_t *p = (volatile uint8_t *)ptr;
  while (len--) *p++ = 0;
}
static inline void *mlk_memcpy(void *dest, const void *src, size_t n)
{
  return __builtin_memcpy(dest, src, n);
}
static inline void *mlk_memset(void *s, int c, size_t n)
{
  return __builtin_memset(s, c, n);
}
#endif

#include "mlkem-native/mlkem/mlkem_native_config.h"
#endif
