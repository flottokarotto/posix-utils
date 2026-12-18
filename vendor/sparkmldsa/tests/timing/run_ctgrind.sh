#!/usr/bin/env bash
set +e
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$DIR/../.."
BIN="$DIR/bin"
export ALR_NON_INTERACTIVE=1
export NO_COLOR=1

if ! command -v valgrind >/dev/null 2>&1; then
  echo "valgrind not installed (run inside nix develop for ctgrind); aborting"
  exit 2
fi

echo "Rebuilding library + timing harnesses in ctgrind mode..."
( cd "$DIR" && SPARKMLDSA_BUILD_MODE=ctgrind alr -n --no-tty build ) || exit 2

if [ -n "${NIX_CC:-}" ] && [ -f "$NIX_CC/nix-support/dynamic-linker" ]; then
  nix_ld="$(cat "$NIX_CC/nix-support/dynamic-linker")"
  command -v patchelf >/dev/null 2>&1 || { echo "patchelf not installed; aborting"; exit 2; }
  for exe in "$BIN"/*; do
    [ -x "$exe" ] && [ -f "$exe" ] && patchelf --set-interpreter "$nix_ld" "$exe"
  done
fi

run_one() {
  local name="$1" mode="$2" want="${3:-}"
  local exe="$BIN/$name"
  local out status errs
  out=$(valgrind --tool=memcheck --error-exitcode=1 --track-origins=yes --quiet "$exe" 2>&1)
  status=$?
  errs=$(echo "$out" | grep -E -c "Use of uninitiali[sz]ed|Conditional jump.*uninitiali[sz]ed")
  if [ "$mode" = "canary" ]; then
    if [ "$status" -ne 0 ] || [ "$errs" -gt 0 ]; then
      echo "  PASS  $name ($errs errors — canary leak detected as expected)"
      return 0
    else
      echo "  FAIL  $name (0 errors — canary should have leaked)"
      echo "$out" | sed 's/^/      /' | head -30
      return 1
    fi
  elif [ "$mode" = "exact" ]; then
    if [ "$errs" -eq "$want" ]; then
      echo "  PASS  $name ($errs errors — exactly the $want classified sites)"
      return 0
    else
      echo "  FAIL  $name ($errs errors — expected exactly $want classified sites)"
      echo "$out" | sed 's/^/      /'
      return 1
    fi
  else
    if [ "$status" -eq 0 ] && [ "$errs" -eq 0 ]; then
      echo "  PASS  $name (0 errors — constant-time)"
      return 0
    else
      echo "  FAIL  $name ($errs errors — secret-dependent op detected)"
      echo "$out" | sed 's/^/      /' | head -40
      return 1
    fi
  fi
}

echo "=== ctgrind constant-time analysis (ML-DSA-65) ==="
fail=0
run_one ct_negative_control canary || fail=1
#  ct_sign: exactly SIX classified sites (zero in NTT/Decompose/BitUnpack/Pack_Z):
#    1-2. Prepare_Sign_Key / Sign_Mu: SK_Decode range-check flag SK_OK (always True for valid SK)
#    3.   SampleInBall: rejection bound check (J > I) driven by public SHAKE256 challenge C_Tilde
#         (index-free constant-time scan eliminated the old 4th site in DSA-M1)
#    4.   Sign_Mu Reject1: FIPS 204 Alg 7 norm check (||z|| or ||r0||) after branchless max
#    5.   Sign_Mu Reject2: FIPS 204 Alg 7 norm/hint check (||c*t0|| or weight(h)) after branchless max
#    6.   HintBitPack: packs the public hint vector h after acceptance
#  Any higher count is a new secret-dependent branch/index; any lower count means
#  taint stopped reaching Sign_Mu.
run_one ct_sign exact 6 || fail=1

if [ "$fail" -eq 0 ]; then
  echo "=== ALL ctgrind checks pass ==="
else
  echo "=== CTGRIND CONSTANT-TIME REGRESSION ==="
fi

( cd "$ROOT" && SPARKMLDSA_BUILD_MODE=optimize alr -n --no-tty build >/dev/null 2>&1 ) || true
exit "$fail"
