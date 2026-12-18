#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

case "${1:-dudect}" in
  dudect)  bash tests/timing/run_dudect.sh ;;
  ctgrind) bash tests/timing/run_ctgrind.sh ;;
  all)     bash tests/timing/run_ctgrind.sh && bash tests/timing/run_dudect.sh ;;
  *)       echo "usage: $0 [ctgrind|dudect|all]" >&2; exit 2 ;;
esac
