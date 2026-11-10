# ML-KEM-768 integration status

**Branch:** `feature/mlkem-native-integration`  
**Status:** IMPLEMENTATION SCAFFOLD COMMITTED — NATIVE BUILD AND CRYPTOGRAPHIC TESTS NOT RUN  
**Production:** DENY / NOT ENABLED

## Implemented in this branch

- Fixed ML-KEM-768 parameter and byte-size contract.
- Python adapter with explicit absolute library path, strict length checks, stable failure codes, and no runtime download or fallback.
- C ABI shim using the upstream deterministic ML-KEM APIs.
- Portable CMake target configured for the pinned source tree and caller-supplied CSPRNG coins.
- Exact upstream commit inventory for all four supplied AppelJr repositories.
- Third-party boundary notes and explicit warnings for libjade and SLH-DSA-C.

## Remaining blockers — must be resolved before production

1. Materialize `AppelJr/mlkem-native` at commit `898f07f8b746e00d9dc03a113dc93f39fa74b9e5` as an approved offline dependency. The GitHub contents interface used for this branch cannot create a Git submodule gitlink; no false submodule entry has been added.
2. Build the native library with the pinned source and the documented CMake target.
3. Run C compiler, linker, upstream ACVP/Wycheproof, GateOne KAT, round-trip, malformed-input, and failure tests on the target platform.
4. Verify the compiled binary, toolchain, dependency manifest, and source pin.
5. Review secret handling and the actual OS CSPRNG integration at the call site. This adapter intentionally accepts randomness as an explicit argument; it does not silently source or persist it.
6. Complete independent cryptographic review and owner production approval.

## Test status

- Adapter test cases authored: PASS as authored (not executed in this remote branch operation).
- Python test suite: NOT RUN.
- C compilation/link: NOT RUN.
- ACVP/Wycheproof: NOT RUN.
- Target-device validation: NOT RUN.
- Production enablement: DENY.

No result is described as tested unless a test runner produced evidence.
