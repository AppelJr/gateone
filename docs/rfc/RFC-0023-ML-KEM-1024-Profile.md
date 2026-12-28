# RFC-0023 — GateOne ML-KEM-1024 Profile

**Status:** Proposed additive profile; implementation code and tests added, native runtime NOT ACTIVATED.
**Owner:** Appel420
**Source:** AppelJr/mlkem-native, pinned commit 898f07f8b746e00d9dc03a113dc93f39fa74b9e5.
**Standard:** NIST FIPS 203 (ML-KEM).

## 1. Decision

Add ML-KEM-1024 as a distinct, separately namespaced profile alongside the existing ML-KEM-768 profile. Do not replace ML-KEM-768, silently negotiate down, or infer a profile from buffer sizes.

ML-KEM-1024 is a KEM, not a signature scheme. ML-DSA-87 remains the signature and authorization-receipt algorithm. The OQS metadata keys named signature_keypair / signature_enc are wrapper naming conventions; they do not change the underlying ML-KEM key-generation, encapsulation, and decapsulation semantics.

## 2. Profile parameters

| Parameter | ML-KEM-1024 |
|---|---:|
| NIST security category | 5 |
| Public key | 1,568 bytes |
| Secret key | 3,168 bytes |
| Ciphertext | 1,568 bytes |
| Shared secret | 32 bytes |
| Deterministic keypair coins | 64 bytes |
| Deterministic encapsulation coins | 32 bytes |

These sizes are profile invariants enforced by the C ABI and Python boundary. Incorrect lengths are rejected before entering the native implementation.

## 3. Native implementation boundary

The profile uses the already pinned mlkem-native source tree. It compiles the same upstream implementation with:
- MLK_CONFIG_PARAMETER_SET=1024;
- MLK_CONFIG_NAMESPACE_PREFIX=gateone_mlkem1024;
- MLK_CONFIG_NO_RANDOMIZED_API.

The distinct namespace prevents symbol collisions with the existing ML-KEM-768 shared library. The exported GateOne ABI is:
- gateone_mlkem1024_keypair;
- gateone_mlkem1024_encapsulate;
- gateone_mlkem1024_decapsulate.

The native shim calls the upstream deterministic APIs and requires caller-supplied CSPRNG coins. The caller is responsible for providing fresh, unpredictable coins. The Python adapter zeroizes its temporary coin buffers and the temporary secret-key copy after the native call.

The shared-library path is explicit through GATEONE_MLKEM1024_LIBRARY. The adapter does not search arbitrary paths, download sources, compile on demand, or fall back to the 768 library.

## 4. liboqs glue separation

The supplied integration/liboqs/fips202x4_glue.h belongs to a liboqs FIPS202x4 integration path. It aliases OQS FIPS202x4 symbols and must not be mixed into this native mlkem-native target. This profile does not add liboqs as a dependency and does not claim OQS compatibility. A future liboqs adapter must be a separate provider with its own source pin, build path, API contract, tests, and activation gate.

## 5. Build

From the repository root, initialize the exact pinned submodules and run:

~~~sh
./integration/pqc-circuit/build-native.sh
~~~

The script builds and tests the upstream ML-KEM source, then builds both GateOne ML-KEM-768 and ML-KEM-1024 shared-library shims in separate build directories. Build output is not provider activation.

## 6. Authorization and evidence

GateOne authorization remains independent of the cryptographic provider. ML-KEM-1024 cannot authorize its own use. The provider is not registered as production eligible, and no machine route may select it until all activation gates are satisfied.

SCAR records profile identity, source pin, build artifact hash, test evidence, policy version, authorization receipt, and outcome. It must never record private keys, coins, ciphertext plaintext, or shared secrets.

## 7. Activation gates

Before runtime activation:
1. Reproducible native build from the exact pinned source.
2. Official NIST ACVP/KAT vectors pass for ML-KEM-1024.
3. Keypair / encapsulation / decapsulation round-trip tests pass.
4. Malformed key, ciphertext, and length rejection tests pass.
5. Cross-profile tests prove 768 and 1024 symbols and adapters cannot be confused.
6. Constant-time and memory-safety review for supported architectures.
7. ARM64 and target-device build/runtime evidence.
8. SCAR durable receipt and independent verification.
9. Independent release review and explicit owner approval.

**Current status:** code and non-native boundary tests added; native build and KAT/ACVP validation NOT_RUN; runtime disabled; production eligibility false.
