# ML-KEM-1024 Integration Status

**Profile:** ML-KEM-1024 / FIPS 203
**Source pin:** AppelJr/mlkem-native @ 898f07f8b746e00d9dc03a113dc93f39fa74b9e5
**Runtime:** DISABLED
**Production eligibility:** FALSE

## Implemented in the repair branch

- Separate C ABI shim at src/gateone/enclave/native1024/mlkem1024_ffi.c.
- Separate CMake target with ML-KEM-1024 parameter set and gateone_mlkem1024 symbol namespace.
- Separate Python adapter loaded only from GATEONE_MLKEM1024_LIBRARY.
- Exact FIPS 203 profile lengths enforced at the C and Python boundaries.
- No fallback to the ML-KEM-768 library.
- Deterministic coin buffers and temporary secret-key copies are zeroized in the Python adapter.
- Integration manifest registers ML-KEM-1024 as a separate candidate profile.
- Build script compiles both 768 and 1024 shims from the same pinned upstream source.

## Verification state

| Gate | State |
|---|---|
| Python profile constants and input validation tests | Added; CI pending |
| Native C compilation | Initial attempt FAILED at the existing ML-KEM-768 target because C90 treated upstream ULL constants as errors; both adapter targets changed to C99; rerun pending |
| Native round-trip | NOT_RUN; CTest self-test added for the ML-KEM-1024 shim |
| Python ctypes round-trip | Added to the pinned native build script; rerun pending |\n| Official NIST ACVP/KAT vectors | NOT_RUN |
| Malformed ciphertext and key tests against native library | NOT_RUN |
| x86_64 / ARM64 constant-time review | NOT_RUN |
| iOS target-device runtime | NOT_RUN |
| SCAR durable BLAKE3-512 signed build receipt | NOT_RUN |
| Owner approval to activate | NOT GRANTED |

## Integration separation

The supplied liboqs FIPS202x4 glue is not compiled into this native provider. It belongs to a separate liboqs build path and would require its own dependency pin and provider adapter. ML-KEM remains a KEM; ML-DSA-87 remains the separate signature algorithm.

No key, seed, ciphertext payload, or shared secret is emitted to logs or SCAR. The profile cannot be selected by production routing while runtime_enabled is false.
