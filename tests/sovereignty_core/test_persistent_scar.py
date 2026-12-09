from __future__ import annotations

import pytest

from sovereignty_core.audit.persistent_scar import PersistentSCARLedger
from sovereignty_core.audit.scar import SCARActor, SCARLedgerError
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
