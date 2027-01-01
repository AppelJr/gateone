#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
MLKEM="$ROOT/third_party/pqc/mlkem-native"
MLDSA="$ROOT/third_party/pqc/mldsa-native"

for source in "$MLKEM" "$MLDSA"; do
  if [[ ! -f "$source/Makefile" ]]; then
    printf 'Required PQC source checkout is missing: %s\n' "$source" >&2
    printf 'Initialize the pinned submodules before building.\n' >&2
    exit 2
  fi
done

# Build the upstream static libraries, then run each upstream test target.
# No provider is registered with GateOne by this build step.
make -C "$MLKEM" lib
make -C "$MLKEM" test

make -C "$MLDSA" lib
make -C "$MLDSA" test

printf '%s\n' "PQC source build and upstream tests completed."
printf '%s\n' "Runtime activation remains a separate owner-approved gate."
