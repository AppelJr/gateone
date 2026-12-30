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

if ! command -v cmake >/dev/null 2>&1; then
  printf '%s\n' "CMake is required to build the GateOne ML-KEM native adapters." >&2
  exit 2
fi
BUILD_ROOT="${BUILD_ROOT:-$ROOT/build/pqc-native}"
cmake -S "$ROOT/src/gateone/enclave/native" -B "$BUILD_ROOT/mlkem768" -DMLKEM_NATIVE_ROOT="$MLKEM"
cmake --build "$BUILD_ROOT/mlkem768" --parallel
cmake -S "$ROOT/src/gateone/enclave/native1024" -B "$BUILD_ROOT/mlkem1024" -DMLKEM_NATIVE_ROOT="$MLKEM"
cmake --build "$BUILD_ROOT/mlkem1024" --parallel
ctest --test-dir "$BUILD_ROOT/mlkem1024" --output-on-failure
GATEONE_MLKEM1024_LIBRARY="$BUILD_ROOT/mlkem1024/libgateone_mlkem1024.so" \
PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}" python3 - <<'PY'
from gateone.enclave.kem1024 import MLKEM1024Backend

backend = MLKEM1024Backend()
keypair = backend.keypair(bytes(range(64)))
if not keypair.ok or keypair.public_key is None or keypair.secret_key is None:
    raise SystemExit("ML-KEM-1024 Python keypair ABI smoke test failed: " + keypair.reason_code)
encapsulated = backend.encapsulate(keypair.public_key, bytes(range(32)))
if not encapsulated.ok or encapsulated.ciphertext is None or encapsulated.shared_secret is None:
    raise SystemExit("ML-KEM-1024 Python encapsulation ABI smoke test failed: " + encapsulated.reason_code)
decapsulated = backend.decapsulate(encapsulated.ciphertext, keypair.secret_key)
if not decapsulated.ok or decapsulated.shared_secret != encapsulated.shared_secret:
    raise SystemExit("ML-KEM-1024 Python decapsulation ABI smoke test failed: " + decapsulated.reason_code)
print("ML-KEM-1024 Python ABI round-trip PASS")
PY

make -C "$MLDSA" lib
make -C "$MLDSA" test

printf '%s\n' "PQC source build, both ML-KEM native shims, and upstream tests completed."
printf '%s\n' "Runtime activation remains a separate owner-approved gate."
