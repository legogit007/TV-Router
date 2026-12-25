#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Both return 1, or 0 with out zeroed.
int tvr_seal(uint8_t *out, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *in, size_t in_len,
             const uint8_t *ad, size_t ad_len);
int tvr_open(uint8_t *out, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *in, size_t in_len,
             const uint8_t *ad, size_t ad_len);

#ifdef __cplusplus
}
#endif
