// BoringSSL ML-KEM-768 and ML-KEM-1024 deterministic differential oracle.
// Exposes flat C entry points calling BoringSSL's BCM FIPS module directly.

#include <cstdint>
#include <cstring>

#include <openssl/bytestring.h>
#include <openssl/mlkem.h>
#include "crypto/fipsmodule/bcm_interface.h"

extern "C" {

// ML-KEM-768: keygen from 64-byte seed (d || z) -> 1184-byte EK, 2400-byte DK.
int bssl_mlkem768_keygen(const uint8_t *seed64,
                         uint8_t *ek_out,
                         uint8_t *dk_out) {
  MLKEM768_private_key priv;
  bssl::BCM_mlkem768_generate_key_external_seed(ek_out, &priv, seed64);
  CBB cbb;
  size_t dk_len = 0;
  if (!CBB_init_fixed(&cbb, dk_out, BCM_MLKEM768_PRIVATE_KEY_BYTES)) return 0;
  if (bssl::BCM_mlkem768_marshal_private_key(&cbb, &priv) != bssl::bcm_status::approved) {
    return 0;
  }
  if (!CBB_finish(&cbb, nullptr, &dk_len) || dk_len != BCM_MLKEM768_PRIVATE_KEY_BYTES) {
    return 0;
  }
  return 1;
}

// ML-KEM-768: validate EK (returns 1 if valid, 0 if invalid).
int bssl_mlkem768_ek_valid(const uint8_t *ek, size_t ek_len) {
  MLKEM768_public_key pub;
  CBS cbs;
  CBS_init(&cbs, ek, ek_len);
  return bssl::BCM_mlkem768_parse_public_key(&pub, &cbs) == bssl::bcm_status::approved ? 1 : 0;
}

// ML-KEM-768: deterministic encaps from EK + 32-byte entropy m -> 1088-byte CT, 32-byte SS.
int bssl_mlkem768_encaps(const uint8_t *ek,
                         const uint8_t *m32,
                         uint8_t *ct_out,
                         uint8_t *ss_out) {
  MLKEM768_public_key pub;
  CBS cbs;
  CBS_init(&cbs, ek, MLKEM768_PUBLIC_KEY_BYTES);
  if (bssl::BCM_mlkem768_parse_public_key(&pub, &cbs) != bssl::bcm_status::approved) {
    return 0;
  }
  bssl::BCM_mlkem768_encap_external_entropy(ct_out, ss_out, &pub, m32);
  return 1;
}

// ML-KEM-768: decap using NIST 2400-byte DK + 1088-byte CT -> 32-byte SS.
int bssl_mlkem768_decap(const uint8_t *dk,
                        const uint8_t *ct,
                        uint8_t *ss_out) {
  MLKEM768_private_key priv;
  CBS cbs;
  CBS_init(&cbs, dk, BCM_MLKEM768_PRIVATE_KEY_BYTES);
  if (bssl::BCM_mlkem768_parse_private_key(&priv, &cbs) != bssl::bcm_status::approved) {
    return 0;
  }
  return bssl::BCM_mlkem768_decap(ss_out, ct, MLKEM768_CIPHERTEXT_BYTES, &priv) ==
                 bssl::bcm_status::approved
             ? 1
             : 0;
}

// ML-KEM-1024: keygen from 64-byte seed (d || z) -> 1568-byte EK, 3168-byte DK.
int bssl_mlkem1024_keygen(const uint8_t *seed64,
                          uint8_t *ek_out,
                          uint8_t *dk_out) {
  MLKEM1024_private_key priv;
  bssl::BCM_mlkem1024_generate_key_external_seed(ek_out, &priv, seed64);
  CBB cbb;
  size_t dk_len = 0;
  if (!CBB_init_fixed(&cbb, dk_out, BCM_MLKEM1024_PRIVATE_KEY_BYTES)) return 0;
  if (bssl::BCM_mlkem1024_marshal_private_key(&cbb, &priv) != bssl::bcm_status::approved) {
    return 0;
  }
  if (!CBB_finish(&cbb, nullptr, &dk_len) || dk_len != BCM_MLKEM1024_PRIVATE_KEY_BYTES) {
    return 0;
  }
  return 1;
}

// ML-KEM-1024: validate EK (returns 1 if valid, 0 if invalid).
int bssl_mlkem1024_ek_valid(const uint8_t *ek, size_t ek_len) {
  MLKEM1024_public_key pub;
  CBS cbs;
  CBS_init(&cbs, ek, ek_len);
  return bssl::BCM_mlkem1024_parse_public_key(&pub, &cbs) == bssl::bcm_status::approved ? 1 : 0;
}

// ML-KEM-1024: deterministic encaps from EK + 32-byte entropy m -> 1568-byte CT, 32-byte SS.
int bssl_mlkem1024_encaps(const uint8_t *ek,
                          const uint8_t *m32,
                          uint8_t *ct_out,
                          uint8_t *ss_out) {
  MLKEM1024_public_key pub;
  CBS cbs;
  CBS_init(&cbs, ek, MLKEM1024_PUBLIC_KEY_BYTES);
  if (bssl::BCM_mlkem1024_parse_public_key(&pub, &cbs) != bssl::bcm_status::approved) {
    return 0;
  }
  bssl::BCM_mlkem1024_encap_external_entropy(ct_out, ss_out, &pub, m32);
  return 1;
}

// ML-KEM-1024: decap using NIST 3168-byte DK + 1568-byte CT -> 32-byte SS.
int bssl_mlkem1024_decap(const uint8_t *dk,
                         const uint8_t *ct,
                         uint8_t *ss_out) {
  MLKEM1024_private_key priv;
  CBS cbs;
  CBS_init(&cbs, dk, BCM_MLKEM1024_PRIVATE_KEY_BYTES);
  if (bssl::BCM_mlkem1024_parse_private_key(&priv, &cbs) != bssl::bcm_status::approved) {
    return 0;
  }
  return bssl::BCM_mlkem1024_decap(ss_out, ct, MLKEM1024_CIPHERTEXT_BYTES, &priv) ==
                 bssl::bcm_status::approved
             ? 1
             : 0;
}

}  // extern "C"
