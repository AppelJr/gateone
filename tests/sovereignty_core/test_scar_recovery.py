from __future__ import annotations

import json
import os
import stat

import pytest
from blake3 import blake3

from sovereignty_core.audit.persistent_scar import PersistentSCARLedger
from sovereignty_core.audit.recovery import (
    HASH_ALGORITHM,
    RecoveryError,
    RecoveryKeyStore,
    SCARRecoveryAuthority,
    SCARRootKeyStore,
    open_persistent_scar,
    verify_recovery_receipt,
)
from sovereignty_core.audit.scar import SCARActor, SCARLedgerError
from sovereignty_core.identity.root_of_trust import RootOfTrust, SoftwareTrustBackend


def _root() -> RootOfTrust:
    return RootOfTrust(SoftwareTrustBackend(b"scar-recovery-test-root-secret"))


def _ledger(tmp_path):
    path = tmp_path / "scar.jsonl"
    ledger = PersistentSCARLedger(
        identity_id="human-recovery-test",
        root_of_trust=_root(),
        storage_path=path,
    )
    ledger.append_event(
        "TEST_SOURCE_EVENT",
        actor=SCARActor.DEVICE,
        metadata={"test_case": "recovery"},
    )
    return ledger


def test_recovery_creates_blake3_merkle_and_signed_receipt(tmp_path):
    ledger = _ledger(tmp_path)
    source_bytes = ledger.storage_path.read_bytes()
    key_path = tmp_path / "private" / "recovery-ed25519.key"
    receipt_path = tmp_path / "receipts" / "recovery.json"
    authority = SCARRecoveryAuthority(RecoveryKeyStore(key_path))

    receipt = authority.recover(ledger, receipt_path=receipt_path)

    assert receipt.hash_algorithm == HASH_ALGORITHM == "BLAKE3-512"
    assert receipt.source_journal_digest == blake3(source_bytes).hexdigest(length=64)
    assert len(receipt.source_merkle_root) == 128
    assert len(receipt.final_journal_digest) == 128
    assert receipt.source_event_count == 1
    assert receipt.recovery_event_sequence == 1
    assert receipt.recovery_event_hash == ledger.events[-1].event_hash
    assert ledger.events[-1].event_type == "SCAR_RECOVERY_VERIFIED"
    assert ledger.verify_integrity() is True
    assert receipt_path.is_file()
    persisted = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert persisted["signature"] == receipt.signature
    assert "private_key" not in persisted
    assert verify_recovery_receipt(
        receipt, trusted_public_key=bytes.fromhex(receipt.recovery_public_key)
    ) is True


def test_recovery_retry_reuses_existing_event_and_does_not_duplicate(tmp_path):
    ledger = _ledger(tmp_path)
    authority = SCARRecoveryAuthority(
        RecoveryKeyStore(tmp_path / "private" / "recovery.key")
    )
    receipt_path = tmp_path / "receipt.json"

    first = authority.recover(ledger, receipt_path=receipt_path)
    event_count = len(ledger.events)
    second = authority.recover(ledger, receipt_path=receipt_path)

    assert len(ledger.events) == event_count == 2
    assert second.recovery_event_hash == first.recovery_event_hash
    assert second.source_journal_digest == first.source_journal_digest
    assert second.source_merkle_root == first.source_merkle_root
    assert ledger.verify_integrity() is True


def test_recovery_fails_closed_on_tampered_journal_without_mutating_it(tmp_path):
    ledger = _ledger(tmp_path)
    original = ledger.storage_path.read_bytes()
    tampered = original.replace(b"TEST_SOURCE_EVENT", b"FORGED_SOURCE_EVENT")
    ledger.storage_path.write_bytes(tampered)
    before = ledger.storage_path.read_bytes()
    authority = SCARRecoveryAuthority(
        RecoveryKeyStore(tmp_path / "private" / "recovery.key")
    )

    with pytest.raises(RecoveryError, match="verification failed"):
        authority.recover(ledger, receipt_path=tmp_path / "receipt.json")

    assert ledger.storage_path.read_bytes() == before
    assert not (tmp_path / "receipt.json").exists()


def test_recovery_fails_closed_on_incomplete_final_record(tmp_path):
    ledger = _ledger(tmp_path)
    with ledger.storage_path.open("ab") as stream:
        stream.write(b'{"partial":')
    before = ledger.storage_path.read_bytes()
    authority = SCARRecoveryAuthority(
        RecoveryKeyStore(tmp_path / "private" / "recovery.key")
    )

    with pytest.raises(RecoveryError, match="verification failed"):
        authority.recover(ledger, receipt_path=tmp_path / "receipt.json")

    assert ledger.storage_path.read_bytes() == before


def test_receipt_requires_pinned_public_key_and_valid_signature(tmp_path):
    ledger = _ledger(tmp_path)
    keys = RecoveryKeyStore(tmp_path / "private" / "recovery.key")
    receipt = SCARRecoveryAuthority(keys).recover(
        ledger, receipt_path=tmp_path / "receipt.json"
    )
    wrong_key = RecoveryKeyStore(tmp_path / "other" / "recovery.key")

    assert verify_recovery_receipt(
        receipt, trusted_public_key=wrong_key.public_key_bytes
    ) is False
    changed = dict(receipt.to_dict())
    changed["source_event_count"] += 1
    assert verify_recovery_receipt(
        changed, trusted_public_key=keys.public_key_bytes
    ) is False


def test_recovery_key_is_persisted_with_restricted_permissions(tmp_path):
    key_path = tmp_path / "private" / "recovery.key"
    first = RecoveryKeyStore(key_path)
    second = RecoveryKeyStore(key_path)

    assert first.public_key_bytes == second.public_key_bytes
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(key_path.parent.stat().st_mode) & 0o077 == 0


def test_recovery_key_refuses_permissive_private_key_file(tmp_path):
    key_path = tmp_path / "private" / "recovery.key"
    keys = RecoveryKeyStore(key_path)
    os.chmod(key_path, 0o644)

    with pytest.raises(RecoveryError, match="permissions"):
        RecoveryKeyStore(key_path)


def test_persistent_root_key_survives_restart_and_verifies_scar(tmp_path):
    journal = tmp_path / "scar.jsonl"
    root_path = tmp_path / "root" / "scar-root.key"
    first = open_persistent_scar(
        identity_id="human-stable-root",
        storage_path=journal,
        root_key_path=root_path,
    )
    first.append_event("BEFORE_RESTART", actor=SCARActor.DEVICE)
    first_identity = SCARRootKeyStore(root_path).identity_id

    restarted = open_persistent_scar(
        identity_id="human-stable-root",
        storage_path=journal,
        root_key_path=root_path,
    )

    assert restarted.device_id == first_identity
    assert restarted.verify_integrity() is True
    assert len(restarted.events) == 1
    assert stat.S_IMODE(root_path.stat().st_mode) == 0o600


def test_new_root_key_cannot_authenticate_an_existing_journal(tmp_path):
    journal = tmp_path / "scar.jsonl"
    first = open_persistent_scar(
        identity_id="human-stable-root",
        storage_path=journal,
        root_key_path=tmp_path / "root-a" / "scar-root.key",
    )
    first.append_event("SIGNED_BY_ROOT_A", actor=SCARActor.DEVICE)

    with pytest.raises(SCARLedgerError, match="verification failed"):
        open_persistent_scar(
            identity_id="human-stable-root",
            storage_path=journal,
            root_key_path=tmp_path / "root-b" / "scar-root.key",
        )
