#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$DIR/../.."
BIN="$DIR/bin"
export ALR_NON_INTERACTIVE=1
export NO_COLOR=1

echo "Building timing harnesses in optimize mode..."
( cd "$DIR" && SPARKMLDSA_BUILD_MODE=optimize alr -n --no-tty build )

if [ -n "${NIX_CC:-}" ] && [ -f "$NIX_CC/nix-support/dynamic-linker" ]; then
  nix_ld="$(cat "$NIX_CC/nix-support/dynamic-linker")"
  command -v patchelf >/dev/null 2>&1 || { echo "patchelf not installed; aborting"; exit 2; }
  for exe in "$BIN"/*; do
    [ -x "$exe" ] && [ -f "$exe" ] && patchelf --set-interpreter "$nix_ld" "$exe"
  done
fi

echo "=== dudect statistical timing analysis (ML-DSA-65) ==="
fail=0
if "$BIN/dudect_negative_control"; then
  echo "  FAIL  dudect_negative_control (canary did not detect planted leak!)"
  fail=1
else
  echo "  PASS  dudect_negative_control (planted leak detected as expected)"
fi

if "$BIN/dudect_sign"; then
  echo "  PASS  dudect_sign"
else
  echo "  FAIL  dudect_sign (timing dependence detected!)"
  fail=1
fi

if [ "$fail" -eq 0 ]; then
  echo "=== ALL dudect checks pass ==="
else
  echo "=== DUDECT TIMING REGRESSION ==="
fi

exit "$fail"
