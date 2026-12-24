#include "src/crypto/fipsmodule/cipher/aead.cc.inc"

#include "aead.h"

// Without it BoringSSL quietly compiles in its slow version.
#if !defined(__ARM_NEON)
#error "compile for a processor with NEON"
#endif

// BoringSSL's error queue isn't built: a call here either works or it doesn't.
void ERR_put_error(int, int, int, const char *, unsigned) {}

int tvr_seal(uint8_t *out, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *in, size_t in_len,
             const uint8_t *ad, size_t ad_len) {
  bssl::ScopedEVP_AEAD_CTX ctx;
  size_t out_len;
  if (!EVP_AEAD_CTX_init(ctx.get(), EVP_aead_chacha20_poly1305(), key, 32, 16, nullptr)) {
    OPENSSL_memset(out, 0, in_len + 16);
    return 0;
  }
  return EVP_AEAD_CTX_seal(ctx.get(), out, &out_len, in_len + 16, nonce, 12, in, in_len, ad, ad_len);
}

int tvr_open(uint8_t *out, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *in, size_t in_len,
             const uint8_t *ad, size_t ad_len) {
  bssl::ScopedEVP_AEAD_CTX ctx;
  size_t out_len;
  if (!EVP_AEAD_CTX_init(ctx.get(), EVP_aead_chacha20_poly1305(), key, 32, 16, nullptr)) {
    OPENSSL_memset(out, 0, in_len - 16);
    return 0;
  }
  return EVP_AEAD_CTX_open(ctx.get(), out, &out_len, in_len - 16, nonce, 12, in, in_len, ad, ad_len);
}
