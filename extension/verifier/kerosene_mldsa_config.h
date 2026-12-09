/* Kerosene's build of mldsa-native: ML-DSA-65 and ML-DSA-87 verification only,
 * for the extension, as freestanding WebAssembly (no libc). Everything else is
 * the upstream configuration. */
#ifndef KEROSENE_MLDSA_CONFIG_H
#define KEROSENE_MLDSA_CONFIG_H

#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_NAMESPACE_PREFIX kerosene_mldsa
#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API
#define MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_NO_ASM

/* Verification holds no secrets: nothing to zeroize. */
#define MLD_CONFIG_CUSTOM_ZEROIZE
#define MLD_CONFIG_CUSTOM_MEMCPY
#define MLD_CONFIG_CUSTOM_MEMSET
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
static inline void mld_zeroize(void *ptr, size_t len)
{
  volatile uint8_t *p = (volatile uint8_t *)ptr;
  while (len--) *p++ = 0;
}
static inline void *mld_memcpy(void *dest, const void *src, size_t n)
{
  return __builtin_memcpy(dest, src, n);
}
static inline void *mld_memset(void *s, int c, size_t n)
{
  return __builtin_memset(s, c, n);
}
#endif

#include "mldsa-native/mldsa/mldsa_native_config.h"
#endif
