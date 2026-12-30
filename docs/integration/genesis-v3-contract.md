# Genesis v3 → GateOne Integration

## Contract

- Schema: `sovereignty.genesis.task-envelope.v3`
- Canonical serialization: UTF-8 JSON, sorted keys, compact separators, no ASCII escaping.
- Integrity: BLAKE3-512, 64 output bytes / 128 lowercase hex characters.
- Signature: ML-DSA-87 over the 64 raw digest bytes.
- Parent links: 128-character BLAKE3-512 hex values.
- `signature_b64` and `digest` are excluded from the unsigned digest body.
- Algorithm identifiers are explicit envelope fields and are included in the digest.

Genesis constructs provenance and a route proposal. It does not authorize or create a signing key.

## GateOne verification order

1. Enforce the exact v3 field set and algorithm identifiers.
2. Recompute BLAKE3-512 over the unsigned canonical payload.
3. Validate constraints, actor binding, parent membership, freshness, and expiry.
4. Verify ML-DSA-87 against the owner-provisioned actor public key.
5. Verify policy epoch and approval binding.
6. Bind actor, intent, target, and scope to the Gate request and capability.
7. Atomically reserve the envelope ID against replay.
8. Delegate the final decision to `SovereignAuthority.authorize_operation`.
9. Issue Gate authorization receipt v2 only after ALLOW. The signed receipt carries the exact 128-character Genesis BLAKE3-512 digest in `task_digest`; `hash_algorithm` identifies the digest profile. Identity (`identity_id`), capability, scopes, audience, policy hash, provenance sequence, and short expiry are separately bound.
10. Persist denials in the local BLAKE3-512 hash-chained denial stream.

Any failed or unavailable check denies. Genesis never overrides a Gate decision.

## Local trust store

`ProductionTrustStore` uses v3-namespaced SQLite tables so legacy v2 rows are not silently interpreted as v3 material. Actor-key provisioning requires a 2592-byte ML-DSA-87 public key. The owner provisioning methods are local administrative operations and must not be exposed through MCP or network routes.

The store is software-managed on the local filesystem. It is not a Secure Enclave, HSM, remote quorum, or anti-rollback hardware store. Backups, device-level protection, and rollback detection remain separate deployment requirements.

## Validation boundary

The cross-repository integration test signs a Genesis v3 envelope with an ephemeral ML-DSA-87 test key and submits it through the SQLite-backed GateOne adapter. The final authority in that test is a recording test double. It proves the cryptographic and trust-provider handoff, not the full production policy engine or a network-serving endpoint.

Production status remains **NOT_SECURITY_APPROVED** until the actual owner key custody path, real policy engine path, independent audit findings, and deployment controls are verified. No deployment or merge is implied by this branch.


## Downstream receipt v2

- Schema: `sovereignty.gate.authorization.v2`.
- The signed payload includes `task_digest` as the exact 128-character lowercase hexadecimal Genesis digest. The separate `hash_algorithm` field is `BLAKE3-512`.
- The task digest is the exact Genesis v3 unsigned-envelope digest; it is not a newly generated hash of a transformed task object.
- A downstream verifier must check both `task_id` and `task_digest`, as well as issuer, audience, capability, scopes, signature, and expiry.
- Receipt v1 is not accepted by the v2 verifier. A task-ID-only receipt cannot authorize a different envelope with the same ID.
