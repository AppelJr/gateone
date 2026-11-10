# RFC-0022 — GateOne ML-KEM-768 Integration Profile

**Status:** Implementation branch — review required  
**Version:** 0.2.0  
**Algorithm:** ML-KEM-768 (NIST FIPS 203)  
**Primary backend:** AppelJr/mlkem-native  
**Production status:** NOT ENABLED

## 1. Purpose and separation of duties

This RFC defines ML-KEM-768 as GateOne's post-quantum key-encapsulation backend. It does not replace the existing ML-DSA-87 signature verifier in `src/gateone/verifier/pqc.py`, Ed25519 identity signatures, hardware attestation, or the authority/policy pipeline.

- ML-KEM establishes a shared secret with an encapsulation/decapsulation exchange.
- ML-DSA-87 and Ed25519 provide digital-signature verification.
- A digest is an integrity identifier, not proof of signer identity.
- Hardware attestation is a separate measured-state verification operation.

No model, router, council, MCP caller, or voice interface receives authority from successful KEM operations.

## 2. Fixed profile

| Property | Value |
|---|---|
| Standard | NIST FIPS 203 |
| Parameter set | ML-KEM-768 |
| Public key | 1,184 bytes |
| Secret key | 2,400 bytes |
| Ciphertext | 1,088 bytes |
| Shared secret | 32 bytes |
| Backend | Pinned mlkem-native C implementation |
| Build mode | Portable C backend; native CPU backends are a separately reviewed optimization |
| Randomness | Caller supplies 64 bytes for key generation and 32 bytes for encapsulation from an approved CSPRNG |
| Runtime network | None; library loading and operations are local |
| Fallback | None; unavailable or invalid backend is a hard failure |

The adapter uses the deterministic upstream API with fresh CSPRNG output supplied by the Python boundary. Deterministic APIs MUST NOT be called with fixed, reused, test, or caller-predictable coins in production.

## 3. Pinned upstream source

Repository: https://github.com/AppelJr/mlkem-native  
Pinned commit: `898f07f8b746e00d9dc03a113dc93f39fa74b9e5`

The pin is recorded in `third_party/PQ_UPSTREAM_LOCK.json`. A build MUST verify the checked-out source commit against that pin. No floating branch, tag, network fetch, or silent update is permitted in an air-gapped build.

The upstream README describes C90 portability and formal verification work. Its stated CBMC and HOL-Light coverage has exclusions; it is not a blanket proof of every backend, compiler, platform, or integration boundary. GateOne must independently test its compiled artifact and build configuration.

## 4. API boundary

The native shim exposes only:
- keypair generation from caller-supplied 64-byte coins;
- encapsulation from caller-supplied 32-byte coins;
- decapsulation using the fixed ML-KEM-768 key and ciphertext sizes.

The Python adapter:
- validates exact input lengths and bytes-like types;
- loads only the explicitly configured local shared-library path;
- never downloads or compiles code at runtime;
- reports backend absence as `KEM_BACKEND_UNAVAILABLE`;
- reports malformed inputs and native failures with stable reason codes;
- has no automatic downgrade to ML-KEM-512, ML-KEM-1024, X25519, liboqs, or another provider.

The native API's invalid-ciphertext behavior follows ML-KEM implicit rejection: a syntactically sized ciphertext may decapsulate to a pseudorandom shared secret rather than return a distinguishable validity oracle. Callers MUST NOT add a ciphertext-validity oracle around decapsulation.

## 5. Hybrid mode

Hybrid X25519 + ML-KEM-768 is NOT enabled by this RFC. It requires a separate profile specifying:
- transcript and context binding;
- KDF and combiner construction;
- algorithm identifiers and negotiation;
- downgrade resistance;
- peer identity and signature binding;
- test vectors and interoperability evidence.

A caller MUST NOT concatenate secrets or invent a combiner. Until a separately approved hybrid profile exists, this backend exposes ML-KEM-768 only.

## 6. SCAR / evidence events

Record metadata only; never place private keys, coins, or shared secrets in logs:
- `KEM_KEYPAIR_CREATED`
- `KEM_ENCAPSULATED`
- `KEM_DECAPSULATED`
- `KEM_BACKEND_UNAVAILABLE`
- `KEM_INPUT_REJECTED`
- `KEM_OPERATION_FAILED`
- `KEM_UPSTREAM_PIN_MISMATCH`

Each event should include case/request ID, actor and device identity references, algorithm/profile, backend version and source pin, timestamp and clock source, public artifact identifiers/digests where appropriate, authorization decision, result code, and provenance. Secret material is prohibited.

## 7. Acceptance gates

Before production consideration:
1. Verify the exact upstream commit and all per-file SPDX/license notices.
2. Reproduce the portable C build from the pinned source in the target offline environment.
3. Run upstream ACVP and Wycheproof tests using locally provisioned vectors; do not require network access during the test.
4. Run GateOne known-answer, round-trip, malformed-length, invalid-key, failure, and concurrency tests.
5. Review compiler flags, binary provenance, memory handling, secret lifetime, and platform-specific side-channel assumptions.
6. Verify ML-DSA-87 signature verification remains separate and unchanged.
7. Verify no fallback, production activation, or policy bypass is possible.
8. Obtain independent cryptographic and security review and an explicit production authorization.

A passing wrapper unit test is not a FIPS 140 validation, algorithm certification, formal proof of the compiled binary, or production security approval.
