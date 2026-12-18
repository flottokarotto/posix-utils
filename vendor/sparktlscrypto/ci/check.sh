#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export ALR_NON_INTERACTIVE=1
export NO_COLOR=1

ci/versions.sh
ci/check-fiat-port.sh
python3 tools/gen_p384_fixed_base.py --check
ci/build.sh
ci/smoke.sh
SPARKTLSCRYPTO_U128=emulated ci/smoke.sh
ci/prepared.sh
ci/field25519.sh
ci/base25519.sh
ci/kat.sh
ci/residue.sh
