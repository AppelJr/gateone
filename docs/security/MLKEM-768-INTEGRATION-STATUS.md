# ML-KEM-768 integration status

**Branch:** repair/full-orchestration-spine-20261213
**Status:** UPSTREAM SOURCE TESTS PASS; GATEONE CMAKE ADAPTER BUILD RETRY PENDING
**Production:** DENY / NOT ENABLED

## Implemented

- ML-KEM-768 byte-size and parameter contract.
- Python adapter with explicit absolute library path, strict length checks, stable failure codes, and no runtime download or fallback.
- C ABI shim using the pinned upstream deterministic ML-KEM APIs.
- CMake target using the exact pinned mlkem-native source.
- Additive ML-KEM-1024 profile is defined separately in RFC-0023 with its own symbol namespace, C shim, Python adapter, and CTest self-test.

## Latest native build evidence

The pinned mlkem-native submodule initialized successfully in GitHub Actions. Its upstream build/test target completed, including the upstream ABI checker. The subsequent GateOne CMake adapter build failed because the target declared C90 while upstream Keccak source uses standard ULL integer constants; GCC 15 promoted the resulting C90 warning to an error under -Werror.

Both GateOne ML-KEM CMake targets have now been changed to C99. A new pinned native-source workflow run is queued. The previous failure is not hidden or reclassified as a pass.

## Remaining gates

1. Re-run the ML-KEM-768 CMake adapter build under C99.
2. Build the ML-KEM-1024 adapter and execute its CTest round-trip / invalid-length self-test.
3. Execute the Python ctypes round-trip against the built ML-KEM-1024 shared library.
4. Run official NIST ACVP/KAT vectors and malformed-input tests for both profiles.
5. Verify ARM64 and target-device builds and runtime.
6. Review constant-time properties, toolchain, source pin, and secret handling.
7. Record a durable signed SCAR build/test receipt and obtain independent release review.
8. Obtain explicit owner approval before any provider activation.

## Evidence state

| Gate | State |
|---|---|
| Pinned upstream ML-KEM source initialization | PASS in GitHub Actions |
| Upstream mlkem-native test target | PASS in GitHub Actions |
| GateOne ML-KEM-768 CMake adapter | FAIL on C90 warning; C99 correction committed; rerun pending |
| GateOne ML-KEM-1024 CMake adapter | NOT_RUN in failed attempt; rerun pending |
| ML-KEM-1024 CTest self-test | Added; NOT_RUN |
| Python ctypes ML-KEM-1024 round-trip | Added to build script; NOT_RUN |
| ACVP/KAT | NOT_RUN |
| ARM64 target-device validation | NOT_RUN |
| Production activation | DENY / NOT ENABLED |

The ML-KEM-768 and ML-KEM-1024 profiles remain distinct. No automatic downgrade or cross-profile fallback is permitted.
