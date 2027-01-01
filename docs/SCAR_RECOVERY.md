# SCAR Recovery Authority

## Cryptographic roles

| Material | Algorithm | Purpose |
|---|---|---|
| SCAR root secret | 32-byte secret, used by the existing RootOfTrust Ed25519 backend | Signs SCAR events; the signature algorithm remains Ed25519 |
| SCAR event-chain hash | BLAKE3-512 for new events; SHA3-512 for explicitly recognized legacy records | Links signed events without rewriting historical hashes |
| Recovery receipt key | Ed25519 | Signs the independent recovery receipt |
| Journal digest | BLAKE3-512 (64-byte XOF output) | Fingerprints the exact journal bytes |
| Recovery Merkle tree | Domain-separated BLAKE3-512 | Commits to the ordered, verified SCAR events |

A Merkle root is a commitment, not a signing key. The recovery receipt's public key must be pinned in an independently trusted registry before relying on its signature. The embedded public key alone is not a trust anchor.

## First-time setup and restart

Create the persistent SCAR root key before the first event. Keep the same protected key path across restarts and back it up according to the local key-recovery policy.

```python
from sovereignty_core.audit.recovery import open_persistent_scar
from sovereignty_core.audit.scar import SCARActor

ledger = open_persistent_scar(
    identity_id="YOUR-LOCAL-IDENTITY",
    storage_path="/var/lib/gateone/scar/events.jsonl",
    root_key_path="/var/lib/gateone/keys/scar-root.key",
)

ledger.append_event(
    "SYSTEM_READY",
    actor=SCARActor.DEVICE,
    metadata={"component": "gateone"},
)
```

The root-key directory is created with owner-only permissions and the key file is mode 0600. The root secret is software-managed, not hardware-backed. If a journal was signed with a different or ephemeral root key, a newly generated key cannot verify it. Recovery correctly fails closed; it does not guess, re-sign, or rewrite historical records.

New SCAR events use BLAKE3-512 and carry an explicit hash_algorithm field in the signed document. Existing records without that field are treated only as the historical SHA3-512 profile and are verified byte-for-byte as originally written. The first new BLAKE3-512 event links to the previous historical event hash. No historical record is rewritten or rehashed.

## Verify and issue a recovery receipt

```python
from sovereignty_core.audit.recovery import (
    RecoveryKeyStore,
    SCARRecoveryAuthority,
    open_persistent_scar,
    verify_recovery_receipt,
)

ledger = open_persistent_scar(
    identity_id="YOUR-LOCAL-IDENTITY",
    storage_path="/var/lib/gateone/scar/events.jsonl",
    root_key_path="/var/lib/gateone/keys/scar-root.key",
)
authority = SCARRecoveryAuthority(
    RecoveryKeyStore("/var/lib/gateone/keys/scar-recovery-ed25519.key")
)
receipt = authority.recover(
    ledger,
    receipt_path="/var/lib/gateone/scar/recovery-receipt.json",
)

# Verification requires the public key previously pinned in your trust registry.
# Pass those registry bytes to verify_recovery_receipt; do not trust the
# public key merely because it is embedded in this receipt.
print(receipt.to_dict())
```

The sample's final assertion demonstrates signature verification only when the key is already trusted by the caller. In production, do not trust a key merely because it is embedded in the receipt; compare it to a previously pinned key or approved trust-registry entry.

## Recovery behavior

1. Acquire the persistent journal lock and reload the complete journal.
2. Verify canonical encoding, event schema, identity, sequence, hash chain, and every SCAR event signature.
3. Compute BLAKE3-512 over the exact pre-recovery journal bytes.
4. Compute a domain-separated BLAKE3-512 Merkle root over the ordered verified events.
5. Append `SCAR_RECOVERY_VERIFIED` through the persistent SCAR ledger.
6. Reopen and verify the resulting journal, compute its final BLAKE3-512 digest, and write a separately signed receipt atomically.
7. Repeated receipt issuance reuses the most recent matching recovery event instead of duplicating it.

Corrupt, truncated, incomplete, or unverifiable journals are not modified. This implementation does not reconstruct missing records or alter historical events. Corrections must be appended as new SCAR events.

## Security status

The SCAR event signer and recovery receipt signer currently use the software Ed25519 RootOfTrust/key store. They are not hardware-backed and do not establish an ML-DSA-87 signature on SCAR events. The GateOne authorization-receipt path separately uses an owner-controlled ML-DSA-87 signer. Do not conflate those signature paths or claim dual-signing until a real SCAR ML-DSA signer and independent verifier are integrated and tested.
