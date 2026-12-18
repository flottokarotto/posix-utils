#!/usr/bin/env bash
# Fetch official NIST ACVP FIPS 204 test vectors for ML-DSA (44, 65, 87).
# Pinned to the same usnistgov/ACVP-Server commit as sparkmlkem. Idempotent.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
V="$DIR/vectors"
mkdir -p "$V"

ACVP_REF="975de31eb83d87039ec88934fdc47d8c312b892d"

get() {
    if [ -f "$2" ]; then return 0; fi
    echo "fetching $(basename "$2")"
    curl -sSfL -o "$2.tmp" "$1" && mv "$2.tmp" "$2"
}

BASE="https://raw.githubusercontent.com/usnistgov/ACVP-Server/$ACVP_REF/gen-val/json-files"
get "$BASE/ML-DSA-keyGen-FIPS204/internalProjection.json" "$V/acvp_keygen.json"
get "$BASE/ML-DSA-sigGen-FIPS204/internalProjection.json" "$V/acvp_siggen.json"
get "$BASE/ML-DSA-sigVer-FIPS204/internalProjection.json" "$V/acvp_sigver.json"
echo "ACVP FIPS 204 vectors ready in $V"
