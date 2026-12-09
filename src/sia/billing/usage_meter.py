"""Durable, idempotent usage metering and partner allocation subledger.

This module records measured units and configured rates. It does not assert
that an invoice was issued, cash was collected, or revenue is recognized under
GAAP/IFRS or any contract. Those are separate settlement/accounting controls.
"""
from __future__ import annotations

import hashlib
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN
from pathlib import Path
from typing import Any

from sia.utils.canonical import canonical_bytes


_CENT = Decimal("0.01")
_MILLION = Decimal("1000000")
_GENESIS = "0" * 128
_COLUMNS = (
    "sequence", "idempotency_key", "request_id", "customer_id", "provider_id",
    "model_id", "input_units", "output_units", "input_rate_per_million",
    "output_rate_per_million", "currency", "gross_amount", "partner_id",
    "partner_share_bps", "partner_share_amount", "platform_amount",
    "created_at", "previous_event_hash",
)


class UsageMeterError(RuntimeError):
    """Base error for usage metering failures."""


class IdempotencyConflict(UsageMeterError):
    """An idempotency key was reused for a different usage payload."""


@dataclass(frozen=True)
class UsageEvent:
    sequence: int
    idempotency_key: str
    request_id: str
    customer_id: str
    provider_id: str
    model_id: str
    input_units: int
    output_units: int
    input_rate_per_million: str
    output_rate_per_million: str
    currency: str
    gross_amount: str
    partner_id: str | None
    partner_share_bps: int
    partner_share_amount: str
    platform_amount: str
    created_at: str
    previous_event_hash: str
    event_hash: str


def _money(value: Decimal) -> str:
    return format(value.quantize(_CENT, rounding=ROUND_HALF_EVEN), "f")


def _rate(value: str | Decimal, field: str) -> Decimal:
    if isinstance(value, float):
        raise TypeError(f"{field} must be Decimal or decimal text, never float")
    try:
        parsed = value if isinstance(value, Decimal) else Decimal(value)
    except (InvalidOperation, TypeError, ValueError) as exc:
        raise ValueError(f"{field} is not a valid decimal rate") from exc
    if not parsed.is_finite() or parsed < 0:
        raise ValueError(f"{field} must be finite and non-negative")
    return parsed


def _event_document(row: dict[str, Any]) -> dict[str, Any]:
    return {key: row[key] for key in _COLUMNS}


def _digest(document: dict[str, Any]) -> str:
    return hashlib.sha3_512(canonical_bytes(document)).hexdigest()


class SQLiteUsageMeter:
    """SQLite-backed append-only usage ledger with exact decimal arithmetic.

    The database is local to the configured filesystem path. SQLite
    transactions serialize concurrent writers; UNIQUE(idempotency_key)
    prevents duplicate charging on retries.
    """

    def __init__(self, database_path: str | Path) -> None:
        self._path = Path(database_path).expanduser().absolute()
        if str(database_path) == ":memory:":
            raise ValueError("usage metering requires a durable filesystem database")
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS usage_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    request_id TEXT NOT NULL,
                    customer_id TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    input_units INTEGER NOT NULL CHECK(input_units >= 0),
                    output_units INTEGER NOT NULL CHECK(output_units >= 0),
                    input_rate_per_million TEXT NOT NULL,
                    output_rate_per_million TEXT NOT NULL,
                    currency TEXT NOT NULL CHECK(length(currency) = 3),
                    gross_amount TEXT NOT NULL,
                    partner_id TEXT,
                    partner_share_bps INTEGER NOT NULL CHECK(partner_share_bps BETWEEN 0 AND 10000),
                    partner_share_amount TEXT NOT NULL,
                    platform_amount TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    previous_event_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE
                )
                """
            )
            connection.execute(
                """
                CREATE TRIGGER IF NOT EXISTS usage_events_no_update
                BEFORE UPDATE ON usage_events
                BEGIN SELECT RAISE(ABORT, 'usage ledger is append-only'); END
                """
            )
            connection.execute(
                """
                CREATE TRIGGER IF NOT EXISTS usage_events_no_delete
                BEFORE DELETE ON usage_events
                BEGIN SELECT RAISE(ABORT, 'usage ledger is append-only'); END
                """
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._path, timeout=30, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=30000")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    @staticmethod
    def _identifier(value: str, field: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field} must be a non-empty string")
        return value.strip()

    def record_usage(
        self,
        *,
        idempotency_key: str,
        request_id: str,
        customer_id: str,
        provider_id: str,
        model_id: str,
        input_units: int,
        output_units: int,
        input_rate_per_million: str | Decimal,
        output_rate_per_million: str | Decimal,
        currency: str = "USD",
        partner_id: str | None = None,
        partner_share_bps: int = 0,
    ) -> UsageEvent:
        """Append one measured usage event; identical retries return same event."""
        identifiers = {
            "idempotency_key": self._identifier(idempotency_key, "idempotency_key"),
            "request_id": self._identifier(request_id, "request_id"),
            "customer_id": self._identifier(customer_id, "customer_id"),
            "provider_id": self._identifier(provider_id, "provider_id"),
            "model_id": self._identifier(model_id, "model_id"),
        }
        for name, units in (("input_units", input_units), ("output_units", output_units)):
            if isinstance(units, bool) or not isinstance(units, int) or units < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        in_rate = _rate(input_rate_per_million, "input_rate_per_million")
        out_rate = _rate(output_rate_per_million, "output_rate_per_million")
        if not isinstance(currency, str) or len(currency) != 3 or not currency.isascii() or not currency.isalpha():
            raise ValueError("currency must be a three-letter ASCII ISO currency code")
        currency = currency.upper()
        if isinstance(partner_share_bps, bool) or not isinstance(partner_share_bps, int) or not 0 <= partner_share_bps <= 10000:
            raise ValueError("partner_share_bps must be an integer from 0 through 10000")
        if partner_id is not None:
            partner_id = self._identifier(partner_id, "partner_id")
        if partner_share_bps and partner_id is None:
            raise ValueError("partner_id is required when partner_share_bps is non-zero")

        gross = (
            (Decimal(input_units) * in_rate + Decimal(output_units) * out_rate)
            / _MILLION
        ).quantize(_CENT, rounding=ROUND_HALF_EVEN)
        partner_amount = (
            gross * Decimal(partner_share_bps) / Decimal(10000)
        ).quantize(_CENT, rounding=ROUND_HALF_EVEN)
        platform_amount = gross - partner_amount

        payload = {
            **identifiers,
            "input_units": input_units,
            "output_units": output_units,
            "input_rate_per_million": format(in_rate, "f"),
            "output_rate_per_million": format(out_rate, "f"),
            "currency": currency,
            "gross_amount": _money(gross),
            "partner_id": partner_id,
            "partner_share_bps": partner_share_bps,
            "partner_share_amount": _money(partner_amount),
            "platform_amount": _money(platform_amount),
        }

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT * FROM usage_events WHERE idempotency_key = ?",
                (identifiers["idempotency_key"],),
            ).fetchone()
            if existing is not None:
                event = self._from_row(existing)
                if self._payload(event) != payload:
                    connection.rollback()
                    raise IdempotencyConflict(
                        "idempotency_key already exists with a different usage payload"
                    )
                connection.commit()
                return event

            previous = connection.execute(
                "SELECT sequence, event_hash FROM usage_events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            sequence = int(previous["sequence"]) + 1 if previous else 1
            previous_hash = str(previous["event_hash"]) if previous else _GENESIS
            document = {
                "sequence": sequence,
                **payload,
                "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "previous_event_hash": previous_hash,
            }
            event_hash = _digest(document)
            connection.execute(
                """
                INSERT INTO usage_events (
                    sequence, idempotency_key, request_id, customer_id, provider_id,
                    model_id, input_units, output_units, input_rate_per_million,
                    output_rate_per_million, currency, gross_amount, partner_id,
                    partner_share_bps, partner_share_amount, platform_amount,
                    created_at, previous_event_hash, event_hash
                ) VALUES (
                    :sequence, :idempotency_key, :request_id, :customer_id, :provider_id,
                    :model_id, :input_units, :output_units, :input_rate_per_million,
                    :output_rate_per_million, :currency, :gross_amount, :partner_id,
                    :partner_share_bps, :partner_share_amount, :platform_amount,
                    :created_at, :previous_event_hash, :event_hash
                )
                """,
                {**document, "event_hash": event_hash},
            )
            connection.commit()
            return self._from_row(
                connection.execute(
                    "SELECT * FROM usage_events WHERE sequence = ?", (sequence,)
                ).fetchone()
            )

    @staticmethod
    def _payload(event: UsageEvent) -> dict[str, Any]:
        return {
            "idempotency_key": event.idempotency_key,
            "request_id": event.request_id,
            "customer_id": event.customer_id,
            "provider_id": event.provider_id,
            "model_id": event.model_id,
            "input_units": event.input_units,
            "output_units": event.output_units,
            "input_rate_per_million": event.input_rate_per_million,
            "output_rate_per_million": event.output_rate_per_million,
            "currency": event.currency,
            "gross_amount": event.gross_amount,
            "partner_id": event.partner_id,
            "partner_share_bps": event.partner_share_bps,
            "partner_share_amount": event.partner_share_amount,
            "platform_amount": event.platform_amount,
        }

    @staticmethod
    def _from_row(row: sqlite3.Row) -> UsageEvent:
        return UsageEvent(**{key: row[key] for key in UsageEvent.__dataclass_fields__})

    def read_all(self) -> tuple[UsageEvent, ...]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT * FROM usage_events ORDER BY sequence"
            ).fetchall()
        return tuple(self._from_row(row) for row in rows)

    def verify_chain(self) -> bool:
        previous_hash = _GENESIS
        expected_sequence = 1
        for event in self.read_all():
            if event.sequence != expected_sequence or event.previous_event_hash != previous_hash:
                return False
            document = {
                "sequence": event.sequence,
                **self._payload(event),
                "created_at": event.created_at,
                "previous_event_hash": event.previous_event_hash,
            }
            if _digest(document) != event.event_hash:
                return False
            previous_hash = event.event_hash
            expected_sequence += 1
        return True
