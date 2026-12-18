#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
bash ci/build.sh
bash ci/kat.sh
bash ci/residue.sh
bash ci/timing.sh dudect
bash ci/proof.sh
