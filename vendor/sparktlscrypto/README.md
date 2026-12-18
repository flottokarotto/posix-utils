# SPARKTLSCrypto-Lite

SPARKTLSCrypto-Lite provides pure-Ada/SPARK cryptographic primitives used by SPARKTLS.

This repository is a standalone pure-Ada/SPARK derivative of Jon Andrew's
original [docandrew/SPARKTLSCrypto](https://github.com/docandrew/SPARKTLSCrypto),
with all x86 inline assembly tiers, CPUID probing, and architecture-specific
compiler flags removed.

This crate is under active development and should be treated as alpha-quality
software until the surrounding SPARKTLS stack reaches its verification and
release goals.

## Upstream / Origin

- Original project: <https://github.com/docandrew/SPARKTLSCrypto> (by Jon Andrew, BSD 3-Clause)
- If you need x86-64 hardware-accelerated tiers (`AES-NI`, `VAES`/`AVX2`, `AVX-512`, `BMI2`/`ADX`, `SHA-NI`), use the original upstream repository.
- This repository focuses on a smaller, portable, pure-Ada/SPARK codebase without inline assembly.
- Drop-in compatibility: the Alire crate is named `sparktlscrypto_lite`, while `sparktlscrypto.gpr` and the `SPARKTLSCrypto.*` Ada package hierarchy remain unchanged for drop-in compatibility with `SPARKTLS`.

## Platform Support

This repository is pure Ada/SPARK with no inline assembly, CPUID feature probing,
or architecture-specific compiler flags. It targets 64-bit platforms
(`x86_64`, `aarch64`, `riscv64`) out of the box and 32-bit targets with
`SPARKTLSCRYPTO_U128=emulated`.

Default builds (`optimize`, `native`, `debug`) enable `-fstrub=all` and
`-fzero-call-used-regs=used` for compiler-enforced stack and register scrubbing
(`ctgrind` builds use `-fstrub=disable` for Valgrind compatibility).

The optional timing tests under `tests/timing` support `ctgrind` on `x86_64`
and `aarch64` Linux (Valgrind memcheck); `dudect` harnesses are `x86_64`-only
(`rdtsc`).

## 128-bit Arithmetic (`SPARKTLSCRYPTO_U128`)

Multi-precision RSA and elliptic-curve field/scalar units use 64-bit limbs and
require 128-bit intermediate products via `SPARKTLSCrypto.U128`:

- `SPARKTLSCRYPTO_U128=native` (default, `src/u128/native/`): wraps
  `Interfaces.Unsigned_128` for 64-bit targets. A compile-time check rejects
  targets where `Interfaces.Unsigned_128'Size /= 128` with a pointer to the
  emulated mode.
- `SPARKTLSCRYPTO_U128=emulated` (for 32-bit targets, `src/u128/emulated/`):
  pure-Ada constant-time 2x64-bit arithmetic with branchless bitwise
  carry/borrow and `Big_Integers`-based GNATprove contracts (built into
  `obj/emulated` and `lib/emulated`).

## Self-Test

`AES_GCM.Self_Test` is the FIPS 140-3 cryptographic algorithm self-test for
AES-GCM (IG 10.3.A): NIST CAVP known answers for encryption and decryption,
AES-128 and AES-256, through the prepared paths, with forged records that must
be rejected and zeroed. A caller runs it before the first use of AES-GCM.

## Build

Use Alire to build the library:

```shell
alr build
```

For a 32-bit target (where `Interfaces.Unsigned_128` is only 64 bits wide):

```shell
SPARKTLSCRYPTO_U128=emulated alr build
```

For a checked debug build:

```shell
SPARKTLSCRYPTO_BUILD_MODE=debug \
SPARKTLSCRYPTO_RUNTIME_CHECKS=enabled \
SPARKTLSCRYPTO_CONTRACTS=enabled \
alr build
```

For local benchmarking tuned to the host CPU, use:

```shell
SPARKTLSCRYPTO_BUILD_MODE=native alr build
```

## Reproducible CI Environment

The Nix flake pins the host tools used by CI:

```shell
nix develop --command alr build
```

The CI lane intentionally builds and checks the crate but does not run
`gnatprove`; proof runs are currently too expensive and toolchain-sensitive
for a default hosted CI gate.

## Formal Proof

Manual proof runs use the Alire-pinned GNATprove toolchain:

```shell
nix develop --command bash ci/proof.sh
```

To verify the emulated 128-bit backend as well:

```shell
SPARKTLSCRYPTO_U128=emulated nix develop --command bash ci/proof.sh
```

This scopes GNATprove to the SPARKTLSCrypto source units, records the invocation
header, and classifies dependency findings separately. GNATprove may still
report SPARKNaCl obligations pulled in through semantic dependencies; reports
under `src/sparktlscrypto-*` are SPARKTLSCrypto findings, while SPARKNaCl
findings should be checked against the upstream crate's own proof expectations.

To increase prover strength for this crate-local proof:

```shell
SPARKTLSCRYPTO_PROOF_LEVEL=2 nix develop --command bash ci/proof.sh
```

Optional timing checks live under `tests/timing`:

```shell
nix develop --command bash ci/timing.sh ctgrind
nix develop --command bash ci/timing.sh dudect
```

## Acknowledgements

Thank you to Chris Allen ([@bitemyapp](https://github.com/bitemyapp)) for a
substantial set of performance and constant-time contributions, each with
differential, timing and benchmark evidence:

- A precomputed fixed-base Curve25519 table, with a constant-time row scan and
  cached mixed addition, for X25519 key generation and Ed25519 signing
- Prepared AES-GCM keys
- 64-bit carries in Curve25519 field multiplication
- Removal of secret-dependent branches from the portable GHASH
- Tracing the GCC array-slice miscompilation behind the `-fno-tree-vrp` build
  flag to its root cause
