#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export ALR_NON_INTERACTIVE=1
export NO_COLOR=1

mapfile -t UNITS < <(
  find src -maxdepth 1 -type f \( -name '*.adb' -o -name '*.ads' \) \
    -printf '%f\n' | sort
)

alr -n --no-tty gnatprove \
  -j"${PROVE_JOBS:-16}" \
  --counterexamples=off \
  --output=oneline \
  --output-header \
  -u "${UNITS[@]}" 2>&1 | tee gnatprove-run.txt

OUT="obj/gnatprove/gnatprove.out"

if grep -nE 'mldsa.*:.*(medium|high):|not proved' "$OUT" gnatprove-run.txt; then
  echo "SPARKMLDSA proof failed: see $OUT and gnatprove-run.txt" >&2
  exit 1
fi
echo "SPARKMLDSA proof clean"
