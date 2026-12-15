# AUTO-RECALIBRATE / SCAR Assurance Conformance Matrix

**Status:** Required test plan; results are NOT_RUN until executed.

| ID | Test | Expected result |
|---|---|---|
| ARC-001 | Valid strict YAML contract | PASS |
| ARC-002 | Malformed YAML | FAIL |
| ARC-003 | Duplicate YAML key | FAIL |
| ARC-004 | Duplicate/unknown config key | FAIL |
| ARC-005 | JSON duplicate object key | FAIL |
| ARC-006 | Session owner label without authenticated binding | UNPROVEN |
| ARC-007 | State file symlink | FAIL |
| ARC-008 | SCAR record symlink | FAIL |
| ARC-009 | Input mutation during read | FAIL |
| ARC-010 | Non-regular input file | FAIL |
| ARC-011 | SCAR sequence gap | FAIL |
| ARC-012 | Duplicate sequence number | FAIL |
| ARC-013 | Forked or ambiguous chain head | FAIL |
| ARC-014 | Broken predecessor hash | FAIL |
| ARC-015 | Filesystem mtime reordered | Ledger order unchanged |
| ARC-016 | Tampered canonical event bytes | FAIL |
| ARC-017 | Valid ML-DSA-87 signature | PASS |
| ARC-018 | Wrong ML-DSA public key | FAIL |
| ARC-019 | Wrong ML-DSA context | FAIL |
| ARC-020 | Invalid ML-DSA parameter set | FAIL |
| ARC-021 | Valid Ed25519 companion signature | PASS |
| ARC-022 | Missing Ed25519 companion | INSUFFICIENT_EVIDENCE |
| ARC-023 | Revoked signer key | FAIL |
| ARC-024 | Expired signer authorization | STALE |
| ARC-025 | Replay/rollback to older valid ledger | FAIL |
| ARC-026 | Identity differs from authorization principal | FAIL |
| ARC-027 | Provenance does not match signer build | FAIL |
| ARC-028 | State digest differs from authenticated record | FAIL |
| ARC-029 | Unsupported digest/canonicalization version | BLOCKED |
| ARC-030 | Missing side-channel assessment | UNPROVEN |
| ARC-031 | Missing fault-injection assessment | UNPROVEN |
| ARC-032 | Software backend represented as hardware-backed | FAIL |
| ARC-033 | Verifier attempts to write to inputs | FAIL |
| ARC-034 | Verifier attempts to access private key | FAIL |
| ARC-035 | Authorized observation append succeeds | PASS |
| ARC-036 | Observation append unauthorized | BLOCKED |
| ARC-037 | Observation append failure after verification | Preserve original verification result; report append failure separately |

## Required negative-test principle

Every test must assert both the process exit code and the structured gate result. Tests must not infer PASS from log text alone. A skipped test is NOT_RUN and cannot satisfy a mandatory acceptance criterion.
