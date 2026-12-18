// BoringSSL ML-DSA-44, ML-DSA-65, and ML-DSA-87 deterministic differential oracle.
// Calls BoringSSL's BCM FIPS module directly for bit-for-bit differential fuzzing.

#include <cstdint>
#include <cstring>

#include <openssl/bytestring.h>
#include <openssl/mldsa.h>
#include "crypto/fipsmodule/bcm_interface.h"

extern "C" {

// Helper macro to generate oracle functions for each ML-DSA parameter set (44, 65, 87).
#define DEFINE_MLDSA_ORACLE(BITS, PRIV_BYTES)                                  \
  int bssl_mldsa##BITS##_keygen(const uint8_t *seed32,                         \
                                uint8_t *pk_out,                               \
                                uint8_t *sk_out) {                             \
    MLDSA##BITS##_private_key priv;                                            \
    if (!bssl::bcm_success(bssl::BCM_mldsa##BITS##_generate_key_external_entropy( \
            pk_out, &priv, seed32))) {                                         \
      return 0;                                                                \
    }                                                                          \
    CBB cbb;                                                                   \
    size_t sk_len = 0;                                                         \
    if (!CBB_init_fixed(&cbb, sk_out, PRIV_BYTES)) return 0;                   \
    if (!bssl::bcm_success(bssl::BCM_mldsa##BITS##_marshal_private_key(&cbb, &priv))) { \
      return 0;                                                                \
    }                                                                          \
    if (!CBB_finish(&cbb, nullptr, &sk_len) || sk_len != PRIV_BYTES) {         \
      return 0;                                                                \
    }                                                                          \
    return 1;                                                                  \
  }                                                                            \
                                                                               \
  int bssl_mldsa##BITS##_sign(const uint8_t *seed32,                           \
                              const uint8_t *msg, size_t msg_len,              \
                              const uint8_t *ctx, size_t ctx_len,              \
                              const uint8_t *rnd32,                            \
                              uint8_t *sig_out) {                              \
    if (ctx_len > 255) return 0;                                               \
    MLDSA##BITS##_private_key priv;                                            \
    uint8_t pk_tmp[MLDSA##BITS##_PUBLIC_KEY_BYTES];                            \
    if (!bssl::bcm_success(bssl::BCM_mldsa##BITS##_generate_key_external_entropy( \
            pk_tmp, &priv, seed32))) {                                         \
      return 0;                                                                \
    }                                                                          \
    uint8_t prefix[2] = {0, static_cast<uint8_t>(ctx_len)};                    \
    return bssl::bcm_success(bssl::BCM_mldsa##BITS##_sign_internal(            \
               sig_out, &priv, msg, msg_len, prefix, 2, ctx, ctx_len, rnd32))  \
               ? 1                                                             \
               : 0;                                                            \
  }                                                                            \
                                                                               \
  int bssl_mldsa##BITS##_sign_internal(const uint8_t *seed32,                  \
                                       const uint8_t *mprime, size_t mp_len,   \
                                       const uint8_t *rnd32,                   \
                                       uint8_t *sig_out) {                     \
    MLDSA##BITS##_private_key priv;                                            \
    uint8_t pk_tmp[MLDSA##BITS##_PUBLIC_KEY_BYTES];                            \
    if (!bssl::bcm_success(bssl::BCM_mldsa##BITS##_generate_key_external_entropy( \
            pk_tmp, &priv, seed32))) {                                         \
      return 0;                                                                \
    }                                                                          \
    return bssl::bcm_success(bssl::BCM_mldsa##BITS##_sign_internal(            \
               sig_out, &priv, mprime, mp_len, nullptr, 0, nullptr, 0, rnd32)) \
               ? 1                                                             \
               : 0;                                                            \
  }                                                                            \
                                                                               \
  int bssl_mldsa##BITS##_sign_mu(const uint8_t *seed32,                        \
                                 const uint8_t *mu64,                          \
                                 const uint8_t *rnd32,                         \
                                 uint8_t *sig_out) {                           \
    MLDSA##BITS##_private_key priv;                                            \
    uint8_t pk_tmp[MLDSA##BITS##_PUBLIC_KEY_BYTES];                            \
    if (!bssl::bcm_success(bssl::BCM_mldsa##BITS##_generate_key_external_entropy( \
            pk_tmp, &priv, seed32))) {                                         \
      return 0;                                                                \
    }                                                                          \
    return bssl::bcm_success(bssl::BCM_mldsa##BITS##_sign_mu_internal(         \
               sig_out, &priv, mu64, rnd32))                                   \
               ? 1                                                             \
               : 0;                                                            \
  }                                                                            \
                                                                               \
  int bssl_mldsa##BITS##_verify(const uint8_t *pk_bytes,                       \
                                const uint8_t *msg, size_t msg_len,            \
                                const uint8_t *ctx, size_t ctx_len,            \
                                const uint8_t *sig) {                          \
    MLDSA##BITS##_public_key pub;                                              \
    CBS cbs;                                                                   \
    CBS_init(&cbs, pk_bytes, MLDSA##BITS##_PUBLIC_KEY_BYTES);                  \
    if (bssl::BCM_mldsa##BITS##_parse_public_key(&pub, &cbs) !=                \
        bssl::bcm_status::approved) {                                          \
      return 0;                                                                \
    }                                                                          \
    return MLDSA##BITS##_verify(&pub, sig, MLDSA##BITS##_SIGNATURE_BYTES,      \
                                msg, msg_len, ctx, ctx_len) == 1               \
               ? 1                                                             \
               : 0;                                                            \
  }

DEFINE_MLDSA_ORACLE(44, BCM_MLDSA44_PRIVATE_KEY_BYTES)
DEFINE_MLDSA_ORACLE(65, BCM_MLDSA65_PRIVATE_KEY_BYTES)
DEFINE_MLDSA_ORACLE(87, BCM_MLDSA87_PRIVATE_KEY_BYTES)

}  // extern "C"
