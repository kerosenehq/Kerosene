/* The extension's ML-DSA-65 and ML-DSA-87 verifier: mldsa-native (the code
 * AWS-LC uses) built as freestanding WebAssembly. JavaScript writes the public
 * key, the signature and the message into `kerosene_buf` and calls
 * `kerosene_verify` / `kerosene_verify_65` (ML-DSA-65) or `kerosene_verify_87`
 * (ML-DSA-87). */
#include <stddef.h>
#include <stdint.h>

#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa-native/mldsa/mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED

#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa-native/mldsa/mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_NO_SHARED

#define PK65_LEN 1952
#define SIG65_LEN 3309
#define PK87_LEN 2592
#define SIG87_LEN 4627
#define MSG_MAX (1 << 20)

static uint8_t buf[PK87_LEN + SIG87_LEN + MSG_MAX];

__attribute__((export_name("kerosene_buf"))) uint8_t *kerosene_buf(void) { return buf; }
__attribute__((export_name("kerosene_msg_max"))) uint32_t kerosene_msg_max(void) { return MSG_MAX; }

/* 0 if the signature (pure ML-DSA-65, empty context) holds, else nonzero. */
__attribute__((export_name("kerosene_verify"))) int kerosene_verify(uint32_t msg_len)
{
  if (msg_len > MSG_MAX) return -1;
  return kerosene_mldsa65_verify(buf + PK65_LEN, buf + PK65_LEN + SIG65_LEN, msg_len, NULL, 0, buf);
}

__attribute__((export_name("kerosene_verify_65"))) int kerosene_verify_65(uint32_t msg_len)
{
  return kerosene_verify(msg_len);
}

/* 0 if the signature (pure ML-DSA-87, empty context) holds, else nonzero. */
__attribute__((export_name("kerosene_verify_87"))) int kerosene_verify_87(uint32_t msg_len)
{
  if (msg_len > MSG_MAX) return -1;
  return kerosene_mldsa87_verify(buf + PK87_LEN, buf + PK87_LEN + SIG87_LEN, msg_len, NULL, 0, buf);
}

/* For a build without bulk memory: what the compiler may still call. */
void *memcpy(void *d, const void *s, size_t n)
{
  uint8_t *a = d;
  const uint8_t *b = s;
  while (n--) *a++ = *b++;
  return d;
}
void *memset(void *d, int c, size_t n)
{
  uint8_t *a = d;
  while (n--) *a++ = (uint8_t)c;
  return d;
}
