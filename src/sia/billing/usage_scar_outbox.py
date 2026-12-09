"""Transactional usage-to-SCAR outbox.

Install this adapter before recording usage. A SQLite trigger writes the usage
event hash into an outbox in the SAME transaction as the usage insert. Delivery
to the separately durable SCAR journal is at-least-once and idempotent across
crashes: the usage hash is the SCAR deduplication key.
"""
from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sovereignty_core.audit.scar import SCARActor


class UsageOutboxError(RuntimeError):
    """Raised when usage evidence cannot be safely reconciled to SCAR."""


class UsageSCAROutbox:
    """Install and drain the durable usage-to-SCAR outbox."""

    def __init__(self, database_path: str | Path, scar_ledger: Any) -> None:
        self._path = Path(database_path).expanduser().absolute()
        if not self._path.is_file():
            raise ValueError("usage database must already exist")
        self._ledger = scar_ledger
        with closing(self._connect()) as db:
            columns = {
                row["name"]
                for row in db.execute("PRAGMA table_info(usage_events)").fetchall()
            }
            if not {"sequence", "event_hash", "created_at"}.issubset(columns):
                raise UsageOutboxError("usage_events schema is incompatible")
            db.execute("""
                CREATE TABLE IF NOT EXISTS usage_scar_outbox (
                    usage_event_hash TEXT PRIMARY KEY,
                    usage_sequence INTEGER NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    delivered_at TEXT
                )
            """)
            db.execute("""
                CREATE TRIGGER IF NOT EXISTS usage_events_enqueue_scar
                AFTER INSERT ON usage_events
                BEGIN
                    INSERT INTO usage_scar_outbox
                        (usage_event_hash, usage_sequence, created_at)
                    VALUES (NEW.event_hash, NEW.sequence, NEW.created_at);
                END
            """)
            db.commit()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self._path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=30000")
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _already_recorded(self, event_hash: str) -> bool:
        for event in self._ledger.events:
            metadata = getattr(event, "metadata", {})
            if isinstance(metadata, Mapping) and metadata.get("usage_event_hash") == event_hash:
                return True
        return False

    def drain(self, *, limit: int = 100) -> int:
        """Deliver pending events; return count newly delivered in this call."""
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer")
        verify = getattr(self._ledger, "verify_integrity", None)
        if not callable(verify) or verify() is not True:
            raise UsageOutboxError("SCAR integrity is not verified; delivery halted")

        delivered = 0
        with closing(self._connect()) as db:
            for _ in range(limit):
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("""
                    SELECT usage_event_hash, usage_sequence
                    FROM usage_scar_outbox
                    WHERE delivered_at IS NULL
                    ORDER BY usage_sequence
                    LIMIT 1
                """).fetchone()
                if row is None:
                    db.commit()
                    break

                event_hash = str(row["usage_event_hash"])
                if not self._already_recorded(event_hash):
                    try:
                        self._ledger.append_event(
                            "USAGE_METERED",
                            actor=SCARActor.DEVICE,
                            metadata={
                                "usage_event_hash": event_hash,
                                "usage_sequence": int(row["usage_sequence"]),
                            },
                        )
                    except Exception as exc:
                        db.rollback()
                        raise UsageOutboxError(
                            f"SCAR append failed; outbox remains pending: {type(exc).__name__}: {exc}"
                        ) from exc

                delivered_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                db.execute(
                    "UPDATE usage_scar_outbox SET delivered_at = ? WHERE usage_event_hash = ? AND delivered_at IS NULL",
                    (delivered_at, event_hash),
                )
                db.commit()
                delivered += 1
        return delivered

    def pending_count(self) -> int:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT COUNT(*) AS n FROM usage_scar_outbox WHERE delivered_at IS NULL"
            ).fetchone()
        return int(row["n"])
