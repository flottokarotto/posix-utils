# SPARKTLSCrypto-Lite CI

`ci/check.sh` is the local wrapper for the reproducible hosted-CI lane. Hosted
CI runs the same wrapper inside the Nix environment:

```shell
nix develop --command bash ci/check.sh
```

Formal proof is intentionally not part of default CI because `gnatprove` runs
are long and sensitive to prover/toolchain differences.

For manual proof of the crate with the pinned Nix/Alire tools:

```shell
nix develop --command bash ci/proof.sh
SPARKTLSCRYPTO_U128=emulated nix develop --command bash ci/proof.sh
```

This scopes GNATprove to the SPARKTLSCrypto source units and fails only on
SPARKTLSCrypto findings. GNATprove may still report SPARKNaCl obligations pulled
in through semantic dependencies; those are classified separately.

Use `SPARKTLSCRYPTO_PROOF_LEVEL=2` to rerun the same crate-local proof at a
stronger prover level.

Timing checks are available as an optional lane:

```shell
nix develop --command bash ci/timing.sh ctgrind
nix develop --command bash ci/timing.sh dudect
```

`ctgrind` runs in the default hosted CI lane on `x86_64` and `aarch64` Linux (both native and
emulated `U128` modes). Any ctgrind finding, harness canary failure, or Valgrind
crash fails the job.

One harness is pinned to an exact count rather than zero: `ct_rsa_sign_crt`
must report exactly 2 memcheck errors (both one decision, the
verify-after-sign check on the RSA CRT path, whose outcome is public by
construction but whose operands derive from the poisoned key). The count is
enforced in both directions (more means a new key-dependent branch, fewer
means the poison stopped reaching the signer) and is not masked from the
tool. See the comment above that entry in `tests/timing/run_ctgrind.sh`.

`dudect` is statistical and machine-sensitive, so it should not be a default
required check.

## ci/fuzz.sh: differential fuzzing

`tests/fuzz/diff_fuzz.adb` checks the pure-SPARK implementation against
independent oracles for a time budget (`ci/fuzz.sh SECONDS [SEED]`, CI uses 60 s
and the fixed default seed; nightly runs should vary the seed). Limbs come from
a carry-adversarial mix (random, 0, all ones, single bits, 2^64 - small,
alternating). Every Montgomery product (`BigNat64.Monty_Mul` at 4 to 64 words)
is checked against a structurally different implementation (schoolbook product
then separated REDC) and against HACL*'s F*-verified
`Hacl_Bignum_Montgomery_bn_mont_mul_u64` when operands are below the modulus;
`BigNat64.Modpow` is checked every 128 rounds against HACL*'s verified
constant-time `mod_exp` at 4, 8, and 16 words; `Fiat_P256.Mul` and `Sqr` are
checked against fiat-crypto's Coq-verified C (`tools/fiat/p256_64.c`, compiled
into the test binary through `tests/fuzz/fiat_oracle.c`); and `AES_GCM`
decryption is checked against one-shot encryption with valid and forged
records. The HACL* sources are the pinned `hacl-star` flake input, exported to
the dev shell as `HACL_STAR_SRC` and compiled through `tests/fuzz/hacl_oracle.c`;
the library itself stays pure Ada/SPARK. A mismatch prints the operands in hex
and fails the lane.

## Prepared AES-GCM

`ci/prepared.sh`, included in `ci/check.sh`, runs the independent OpenSSL EVP
comparison with runtime and contract checks enabled for encryption
(`test_prepared`) and decryption (`test_decrypt`). It requires OpenSSL headers
and libcrypto, supplied by the development shell. The production library
retains its pure Ada/SPARK linkage. See `tests/prepared/README.md` for
alignment, lifecycle, timing, and benchmark coverage. `ct_prepared`,
`ct_decrypt_prepared`, and its negative control `ct_decrypt_status_leak` are in
the ctgrind lane; `dudect_aes_gcm_decrypt` (authentic vs forged tag, tag byte
position, key classes, an A/A noise control and a canary that masks only forged
records) is in the dudect lane. `ci/kat.sh` runs the NIST CAVP GCM decryption
vectors and Wycheproof's AES-GCM vectors.

## Field25519 carry widths

`ci/field25519.sh`, included in `ci/check.sh`, compares 31,800 results against
OpenSSL bignum arithmetic with runtime checks and contracts enabled, then
restores the caller's build configuration. It covers the full documented limb
bounds and checks the exact-limb digest captured before the carry-width change.
See `tests/field25519/README.md` for primitive benchmarks, timing checks and the
related X25519/Ed25519 validation commands.
