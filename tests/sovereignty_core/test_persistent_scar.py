from __future__ import annotations

import pytest
from hashlib import sha3_512
from sia.utils.canonical import canonical_bytes

from sovereignty_core.audit.persistent_scar import PersistentSCARLedger
from sovereignty_core.audit.scar import SCARActor, SCARLedgerError, SHA3_HASH_PROFILE, BLAKE3_HASH_PROFILE
from sovereignty_core.identity.root_of_trust import RootOfTrust, SoftwareTrustBackend


def _root() -> RootOfTrust:
    return RootOfTrust(SoftwareTrustBackend(b"persistent-test-root-secret-32b"))


def test_persistent_scar_survives_restart_and_verifies(tmp_path):
    root = _root()
    path = tmp_path / "scar.jsonl"
    first = PersistentSCARLedger(
        identity_id="human-1", root_of_trust=root, storage_path=path
    )
    first.append_event("REQUEST_AUTHORIZED", actor=SCARActor.HUMAN, metadata={"request_id": "r-1"})
    first.append_event("REQUEST_COMPLETED", actor=SCARActor.DEVICE, metadata={"status": "ok"})

    restarted = PersistentSCARLedger(
        identity_id="human-1", root_of_trust=root, storage_path=path
    )

    assert len(restarted.events) == 2
    assert restarted.events[1].previous_event_hash == restarted.events[0].event_hash
    assert restarted.verify_integrity() is True


def test_separate_instances_serialize_appends_without_lost_events(tmp_path):
    root = _root()
    path = tmp_path / "scar.jsonl"
    one = PersistentSCARLedger(identity_id="human-1", root_of_trust=root, storage_path=path)
    two = PersistentSCARLedger(identity_id="human-1", root_of_trust=root, storage_path=path)

    one.append_event("FIRST", actor=SCARActor.HUMAN)
    two.append_event("SECOND", actor=SCARActor.DEVICE)

    assert len(one.events) == 2  # reads refresh from the shared durable journal
    two.reload()
    assert [event.event_type for event in two.events] == ["FIRST", "SECOND"]
    assert two.verify_integrity() is True


def test_tampered_journal_fails_closed_on_reopen(tmp_path):
    root = _root()
    path = tmp_path / "scar.jsonl"
    ledger = PersistentSCARLedger(identity_id="human-1", root_of_trust=root, storage_path=path)
    ledger.append_event("FIRST", actor=SCARActor.HUMAN)
    path.write_text(path.read_text().replace('"event_type":"FIRST"', '"event_type":"FORGED"'))

    with pytest.raises(SCARLedgerError, match="canonical|verification"):
        PersistentSCARLedger(identity_id="human-1", root_of_trust=root, storage_path=path)


def test_partial_final_record_is_not_silently_repaired(tmp_path):
    root = _root()
    path = tmp_path / "scar.jsonl"
    ledger = PersistentSCARLedger(identity_id="human-1", root_of_trust=root, storage_path=path)
    ledger.append_event("FIRST", actor=SCARActor.HUMAN)
    with path.open("ab") as stream:
        stream.write(b'{"partial":')

    with pytest.raises(SCARLedgerError, match="incomplete"):
        PersistentSCARLedger(identity_id="human-1", root_of_trust=root, storage_path=path)


def test_provider_event_without_capability_is_rejected_before_persist(tmp_path):
    ledger = PersistentSCARLedger(
        identity_id="human-1", root_of_trust=_root(), storage_path=tmp_path / "scar.jsonl"
    )
    with pytest.raises(SCARLedgerError, match="capability provenance"):
        ledger.append_event("PROVIDER_CALL", actor=SCARActor.PROVIDER)
    assert ledger.events == ()
    assert ledger.storage_path.read_bytes() == b"" if ledger.storage_path.exists() else True


def test_legacy_sha3_journal_is_preserved_and_new_appends_use_blake3(tmp_path):
    root = _root()
    path = tmp_path / "scar.jsonl"
    legacy_document = {
        "sequence": 0,
        "event_id": "legacy-event-0001",
        "event_type": "LEGACY_SHA3_EVENT",
        "timestamp": "2026-12-26T00:00:00Z",
        "identity_id": "human-1",
        "actor": "HUMAN",
        "capability_id": None,
        "memory_hash": None,
        "previous_event_hash": "0" * 128,
        "metadata": {},
    }
    signature = root.sign(canonical_bytes(legacy_document)).signature
    legacy_hash = sha3_512(
        canonical_bytes({**legacy_document, "signature": signature})
    ).hexdigest()
    legacy_record = {
        **legacy_document,
        "signature": signature,
        "event_hash": legacy_hash,
    }
    legacy_line = canonical_bytes(legacy_record) + b"\n"
    path.write_bytes(legacy_line)

    ledger = PersistentSCARLedger(
        identity_id="human-1", root_of_trust=root, storage_path=path
    )
    assert ledger.verify_integrity() is True
    assert ledger.events[0].hash_profile == SHA3_HASH_PROFILE
    assert ledger.events[0].event_hash == legacy_hash

    current = ledger.append_event("BLAKE3_AFTER_LEGACY", actor=SCARActor.DEVICE)
    assert current.hash_profile == BLAKE3_HASH_PROFILE
    assert current.signature_algorithm == "Ed25519"
    assert current.previous_event_hash == legacy_hash

    reopened = PersistentSCARLedger(
        identity_id="human-1", root_of_trust=root, storage_path=path
    )
    assert reopened.verify_integrity() is True
    assert [event.hash_profile for event in reopened.events] == [
        SHA3_HASH_PROFILE,
        BLAKE3_HASH_PROFILE,
    ]
    assert path.read_bytes().startswith(legacy_line)


@pytest.mark.parametrize(
    ("environment_name", "environment_value"),
    [
        ("SOVEREIGNTY_ENV", "production"),
        ("GATEONE_ENV", "prod"),
        ("ENVIRONMENT", "production"),
    ],
)
def test_production_persistent_scar_rejects_software_root(
    monkeypatch, tmp_path, environment_name, environment_value
):
    for name in ("SOVEREIGNTY_ENV", "GATEONE_ENV", "ENVIRONMENT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(environment_name, environment_value)
    with pytest.raises(SCARLedgerError, match="HARDWARE_BACKED_ROOT_REQUIRED"):
        PersistentSCARLedger(
            identity_id="human-1",
            root_of_trust=_root(),
            storage_path=tmp_path / "production-scar.jsonl",
        )
