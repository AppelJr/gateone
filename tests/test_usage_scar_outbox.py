from __future__ import annotations

import pytest

from sia.billing.usage_meter import SQLiteUsageMeter
from sia.billing.usage_scar_outbox import UsageSCAROutbox, UsageOutboxError
from sovereignty_core.audit.persistent_scar import PersistentSCARLedger
from sovereignty_core.audit.scar import SCARActor
from sovereignty_core.identity.root_of_trust import RootOfTrust, SoftwareTrustBackend


def _ledger(path):
    return PersistentSCARLedger(
        identity_id="human-1",
        root_of_trust=RootOfTrust(SoftwareTrustBackend(b"outbox-test-root-secret-32-bytes")),
        storage_path=path,
    )


def _record(meter, key="usage-1"):
    return meter.record_usage(
        idempotency_key=key,
        request_id=f"request-{key}",
        customer_id="customer-1",
        provider_id="provider-1",
        model_id="model-1",
        input_units=1000,
        output_units=500,
        input_rate_per_million="2.00",
        output_rate_per_million="4.00",
        currency="USD",
    )


def test_usage_insert_and_outbox_enqueue_are_one_sqlite_transaction(tmp_path):
    meter = SQLiteUsageMeter(tmp_path / "usage.sqlite3")
    outbox = UsageSCAROutbox(tmp_path / "usage.sqlite3", _ledger(tmp_path / "scar.jsonl"))

    _record(meter)

    assert outbox.pending_count() == 1


def test_outbox_drains_to_persistent_scar_and_is_idempotent(tmp_path):
    usage_path = tmp_path / "usage.sqlite3"
    ledger = _ledger(tmp_path / "scar.jsonl")
    meter = SQLiteUsageMeter(usage_path)
    outbox = UsageSCAROutbox(usage_path, ledger)
    event = _record(meter)

    assert outbox.drain() == 1
    assert outbox.pending_count() == 0
    assert len(ledger.events) == 1
    assert ledger.events[0].event_type == "USAGE_METERED"
    assert ledger.events[0].metadata["usage_event_hash"] == event.event_hash
    assert outbox.drain() == 0


def test_crash_after_scar_append_before_outbox_ack_does_not_duplicate(tmp_path, monkeypatch):
    usage_path = tmp_path / "usage.sqlite3"
    ledger = _ledger(tmp_path / "scar.jsonl")
    meter = SQLiteUsageMeter(usage_path)
    outbox = UsageSCAROutbox(usage_path, ledger)
    _record(meter)

    original = outbox._connect
    class FailAck:
        def __init__(self, db):
            self.db = db
            self.once = True
        def __getattr__(self, name):
            return getattr(self.db, name)
        def commit(self):
            if self.once:
                self.once = False
                raise OSError("simulated crash before acknowledgement")
            return self.db.commit()

    monkeypatch.setattr(outbox, "_connect", lambda: FailAck(original()))
    with pytest.raises(OSError, match="simulated crash"):
        outbox.drain()
    monkeypatch.setattr(outbox, "_connect", original)

    assert outbox.pending_count() == 1
    assert outbox.drain() == 1
    assert len(ledger.events) == 1


def test_unverified_scar_fails_closed(tmp_path):
    usage_path = tmp_path / "usage.sqlite3"
    meter = SQLiteUsageMeter(usage_path)
    ledger = _ledger(tmp_path / "scar.jsonl")
    outbox = UsageSCAROutbox(usage_path, ledger)
    _record(meter)
    monkeypatch = None
    ledger.verify_integrity = lambda: False

    with pytest.raises(UsageOutboxError, match="integrity"):
        outbox.drain()
    assert outbox.pending_count() == 1
