# AUTO-RECALIBRATE and SCAR Signer Assurance Contract

**Status:** Proposed implementation contract  
**Version:** 1.0.0  
**Applies to:** GateOne recalibration verification and SCAR evidence acceptance  
**Authority:** Human owner remains the sole authority for granting protected operations.

## 1. Purpose and non-goals

This contract defines the acceptance boundary for recalibration. A recalibration verifier is read-only with respect to the supplied state, configuration, session record, SCAR ledger, trust anchors, and key material. It may emit a report to stdout/stderr. Recording a verification observation is a separate, explicitly authorized operation and is not part of the read-only verifier.

A digest match is an integrity comparison only. It is not proof of record authenticity, signer identity, authorization, provenance, freshness, or physical security.

This contract does not claim that a software verifier can establish resistance to physical side-channel or fault-injection attacks. Those require separately scoped implementation and hardware assessments.

## 2. Authority and trust separation

The verifier MUST keep these fields and decisions distinct:

- **Identity:** the cryptographic principal that signed an artifact.
- **Authorization:** the human grant, capability, scope, and validity period permitting the operation.
- **Provenance:** the source, process, build, and execution path that produced the artifact.

A machine signature MUST NOT be interpreted as human approval. A valid signature MUST NOT grant a capability. A coordinator or provider MUST NOT mint owner authorization.

The verifier MUST NOT load or require a private signing key. Trust anchors are public verification material supplied through an independently governed, pinned trust configuration.

## 3. Required verification order

The verifier MUST execute the following gates in order and fail closed:

1. Validate runtime prerequisites and exact verifier/tool identities.
2. Parse the recalibration YAML with a real YAML parser and validate a strict schema. Duplicate keys, unknown keys, wrong types, invalid nesting, and malformed YAML MUST fail.
3. Parse the session record with duplicate-key rejection and strict field/type validation.
4. Validate owner identity binding without treating a plain-text owner label as authentication.
5. Open state and evidence inputs without following symlinks; reject non-regular files and ambiguous paths.
6. Establish stable input snapshots and detect mutation during verification.
7. Discover SCAR records by authenticated sequence and chain structure, never filesystem modification time.
8. Validate every record's schema, sequence, predecessor link, canonicalization version, digest algorithm, and event hash.
9. Verify the primary ML-DSA-87 signature using the pinned public key and the exact signed bytes/context.
10. Verify the Ed25519 companion signature independently using its pinned public key and exact signed bytes/context.
11. Check signer key status, key identifier/fingerprint, validity interval, revocation, and rollback/freshness policy.
12. Validate authorization evidence and provenance independently of signer identity.
13. Recompute the state digest using the algorithm explicitly declared by the authenticated record and compare it to the authenticated state reference.
14. Emit a result classification. No earlier successful gate may override a later failure.

No automatic repair, reseal, key generation, key rotation, state rewrite, or SCAR append is permitted in verification mode.

## 4. Cryptographic algorithm rules

- The GateOne SCAR ledger currently documents SHA3-512 event hashing and Merkle construction. Do not silently relabel existing SHA3-512 records as BLAKE3.
- Any migration to BLAKE3 MUST be versioned, domain-separated, covered by known-answer tests, and preserve verification of historical records.
- ML-DSA-87 (FIPS 204) is the required primary post-quantum signature for the target assurance profile.
- Ed25519 is a separate companion signature, not a substitute for ML-DSA-87.
- The exact signer executable, source revision, dependency revisions, compiler, linker, flags, target architecture, and binary digest MUST be recorded as build provenance.
- A schema value naming ML-DSA-87 is metadata, not proof that an ML-DSA-87 signature was produced or verified.
- The verifier MUST reject unsupported algorithms, contexts, encodings, parameter sets, or canonicalization versions.

## 5. Side-channel and fault assurance

Signer assurance MUST be reported independently from signature validity.

Required evidence includes:

- exact source and binary identity;
- review of secret-dependent branches, memory access patterns, and generated machine code;
- documented constant-time claims tied to the pinned implementation and target;
- timing and, where applicable, power/EM leakage assessment on the target platform;
- fault-injection threat analysis and test evidence, including detection and fail-safe response;
- key custody and physical tamper-control evidence appropriate to the deployment.

Randomized blinding MUST only be required where the primitive and implementation analysis establish that it is applicable and effective. EM shielding and other physical mitigations are deployment/hardware controls, not properties of a Python append or verification script.

Missing evidence is UNPROVEN, not PASS.

## 6. File and concurrency safety

- Reject symlinks for state, session, config, trust-anchor, signature, and SCAR inputs.
- Require regular files and bounded sizes.
- Use file descriptors and no-follow semantics where supported.
- Capture file identity and metadata before and after reads; reject changes.
- Reject duplicate JSON object keys and non-finite numeric values.
- Reject duplicate sequence numbers, gaps, forks, cycles, ambiguous heads, and predecessor mismatches.
- Filesystem mtime MUST NOT determine authoritative ledger order.
- The verifier MUST NOT create temporary files in the evidence directory or modify input permissions.

## 7. Result taxonomy and exit semantics

The verifier MUST use these result classes:

| Result | Meaning |
|---|---|
| PASS | Every mandatory gate completed and independently verified |
| FAIL | A completed mandatory check disproved an invariant |
| NOT_RUN | A check was not executed |
| BLOCKED | A required tool, trust anchor, or authorization was unavailable |
| UNPROVEN | Evidence does not establish the claim |
| STALE | Evidence is expired, superseded, or outside freshness policy |
| INSUFFICIENT_EVIDENCE | A required artifact or field is absent |

Suggested process exit codes:

- 0: PASS
- 1: FAIL
- 2: BLOCKED / prerequisite unavailable
- 3: UNPROVEN or INSUFFICIENT_EVIDENCE
- 4: STALE
- 64: usage error
- 70: internal verifier error

The report MUST identify each gate and its result. A generic final PASS after a failed or skipped gate is prohibited.

## 8. SCAR observation boundary

The verifier itself is read-only. If policy requires recording its result, a separate authorized recorder MUST append a verification-observation event after the verification process completes. That event MUST identify:

- verifier version and binary digest;
- input artifact identifiers and digests;
- each gate result;
- signer and trust-anchor identifiers;
- verification timestamp and clock-confidence status;
- authorization reference for the observation append;
- verifier execution provenance.

The observation MUST NOT contain private keys, secret material, raw prompts, or private memory content. Failure to append an observation MUST NOT rewrite the verification result as PASS.

## 9. Current repository implementation facts

The current GateOne `src/sovereignty_core/audit/scar.py` implementation is an in-memory ledger. It signs events through `RootOfTrust`, and its Merkle implementation uses SHA3-512. The current `SoftwareTrustBackend` is Ed25519 and explicitly reports `hardware_backed = False`.

The current `SCARAttestation` declaration defaults `signature_algorithm` to `ML-DSA-87`, but `attest_merkle_root()` replaces that value with the algorithm returned by the configured backend and signs with that backend. With the repository's `SoftwareTrustBackend`, the resulting attestation is Ed25519. The current implementation therefore does NOT establish ML-DSA-87 signing or dual-signature verification.

The current `verify_integrity()` verifies the in-memory event chain and the configured backend's signatures. It is not a persistent sealed-record verifier and does not establish external trust-anchor pinning, revocation, rollback protection, or signer binary assurance.

These facts are implementation observations, not acceptance claims.

## 10. Completion criteria

Implementation is complete only when:

- the verifier and schema are implemented;
- positive and negative tests cover every mandatory gate;
- ML-DSA-87 and Ed25519 are independently verified against pinned public keys;
- chain, rollback, duplicate-key, symlink, race, stale-record, and tamper tests pass;
- the read-only guarantee is tested;
- exact signer build provenance and separate side-channel/fault evidence are represented;
- CI runs the complete focused suite;
- an independent review confirms no authority is inferred from a signature alone.

Until then, the existing hash comparison may only report state-hash consistency. It MUST NOT report trusted recalibration.
