# SPARKMLDSA

Pure SPARK/Ada implementation of **ML-DSA (FIPS 204)** for the SPARKTLS stack, covering all three NIST parameter sets (`ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`).

## Design & Verification

- **100% SPARK (`SPARK_Mode => On`), zero C code, zero heap allocation, zero `pragma Assume`.**
- **Strict FIPS 204 conformance:** verified against all 480 pure-mode NIST ACVP FIPS 204 test vectors (`ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204` across internal, external, external-mu, deterministic, and hedged interfaces) and cross-verified byte-for-byte against OpenSSL 3.5+ (RFC 9881 seeds, public keys, expanded secret keys, deterministic signatures, hedged cross-verify, and domain-separation context strings).
- **Constant-time field & polynomial arithmetic:** `Zq` ($q = 8380417 = 2^{23} - 2^{13} + 1$) overrides `+`, `-`, `*` with branchless, division-free reduction and marks `/`, `mod`, `rem` abstract. `Power2Round`, `Decompose`, `HighBits`, `LowBits`, `MakeHint`, `Infinity_Norm`, and `Byte_Seq_Equal` are branchless and division-free.
- **Procedural secret hygiene & stack-residue gate:** every secret-bearing operation uses `out` parameters (never returning key material through anonymous function temporaries), scrubs all secret intermediates and re-initialises `libkeccak` SHAKE256 contexts before returning, and is verified by `ci/residue.sh` (0 stack fragments found, with a planted-leak negative control).
- **Formal proof:** `ci/proof.sh` proves 100% of VCs across `MLDSA` and all three generic instantiations (`ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87`) under GNATprove 16 (`--level=1`) using Z3, CVC5, and Alt-Ergo.
- **Timing analysis:** `ci/timing.sh` runs `dudect` Welch's t-test (with a planted-leak canary) and ships `ctgrind` Valgrind taint harnesses.

## API Overview

```ada
with MLDSA;           use MLDSA;
with MLDSA.ML_DSA_65; use MLDSA.ML_DSA_65;

PK  : Public_Key;   --  1952 bytes
SK  : Secret_Key;   --  4032 bytes
Sig : Signature;    --  3309 bytes
OK  : Boolean;

KeyGen_Internal (Seed_32, PK, SK);
Sign (SK, Msg, Empty_Context, Rnd_32, Sig, OK);
if OK and then Verify (PK, Msg, Empty_Context, Sig) then
   ...
end if;
```

## Build & Gates

```sh
alr build           # library (builds with -fno-tree-vrp in optimised modes)
ci/kat.sh           # unit tests, OpenSSL 3.5+ cross-verify, NIST ACVP FIPS 204
ci/residue.sh       # 256 KB stack-residue scan with planted-leak negative control
ci/timing.sh        # dudect statistical timing analysis with canary
ci/proof.sh         # GNATprove 16 --level=1 whole-crate proof
```
