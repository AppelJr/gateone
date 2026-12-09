from __future__ import annotations

import sqlite3
from contextlib import closing

import pytest

from sia.billing.usage_meter import IdempotencyConflict, SQLiteUsageMeter


def _record(meter: SQLiteUsageMeter, **overrides):
    values = {
        "idempotency_key": "idem-001",
        "request_id": "req-001",
        "customer_id": "customer-1",
        "provider_id": "provider-a",
        "model_id": "model-a",
        "input_units": 1_000_000,
        "output_units": 500_000,
        "input_rate_per_million": "2.00",
        "output_rate_per_million": "4.00",
        "currency": "USD",
        "partner_id": "partner-1",
        "partner_share_bps": 2500,
    }
    values.update(overrides)
    return meter.record_usage(**values)


def test_usage_is_priced_with_decimal_and_partner_split(tmp_path):
    meter = SQLiteUsageMeter(tmp_path / "usage.sqlite3")
    event = _record(meter)

    assert event.gross_amount == "4.00"
    assert event.partner_share_amount == "1.00"
    assert event.platform_amount == "3.00"
    assert meter.verify_chain() is True


def test_retry_is_idempotent_and_does_not_duplicate_charge(tmp_path):
    meter = SQLiteUsageMeter(tmp_path / "usage.sqlite3")
    first = _record(meter)
    retry = _record(meter)

    assert retry == first
    assert len(meter.read_all()) == 1


def test_reused_idempotency_key_with_different_payload_is_rejected(tmp_path):
    meter = SQLiteUsageMeter(tmp_path / "usage.sqlite3")
    _record(meter)

    with pytest.raises(IdempotencyConflict):
        _record(meter, output_units=500_001)


def test_float_rates_and_invalid_units_are_rejected(tmp_path):
    meter = SQLiteUsageMeter(tmp_path / "usage.sqlite3")
    with pytest.raises(TypeError, match="never float"):
        _record(meter, input_rate_per_million=0.1)
    with pytest.raises(ValueError, match="non-negative integer"):
        _record(meter, input_units=-1)


def test_partner_split_requires_partner_and_is_bounded(tmp_path):
    meter = SQLiteUsageMeter(tmp_path / "usage.sqlite3")
    with pytest.raises(ValueError, match="partner_id is required"):
        _record(meter, partner_id=None)
    with pytest.raises(ValueError, match="10000"):
        _record(meter, partner_share_bps=10001)


def test_usage_ledger_is_append_only_and_detects_tampering(tmp_path):
    path = tmp_path / "usage.sqlite3"
    meter = SQLiteUsageMeter(path)
    _record(meter)
    with closing(sqlite3.connect(path)) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute("UPDATE usage_events SET gross_amount='999.00'")
        connection.execute("DROP TRIGGER usage_events_no_update")
        connection.execute("UPDATE usage_events SET gross_amount='999.00'")
        connection.commit()
    assert meter.verify_chain() is False


def test_usage_meter_survives_reopen_and_chains_multiple_events(tmp_path):
    path = tmp_path / "usage.sqlite3"
    first = SQLiteUsageMeter(path)
    _record(first)
    _record(first, idempotency_key="idem-002", request_id="req-002")
    reopened = SQLiteUsageMeter(path)

    assert len(reopened.read_all()) == 2
    assert reopened.read_all()[1].previous_event_hash == reopened.read_all()[0].event_hash
    assert reopened.verify_chain() is True


def test_memory_database_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="durable"):
        SQLiteUsageMeter(":memory:")
