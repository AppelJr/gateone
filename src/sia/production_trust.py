"""Local production trust-provider composition for Genesis -> GateOne.

This module supplies concrete, fail-closed SQLite-backed trust hooks. It is
intended for a single-device deployment with the database on an owner-controlled
local volume. Provisioning methods are administrative operations: they MUST be
called only by an offline owner-controlled setup path, never exposed as an MCP
or network endpoint. Back up and protect the database with the device platform.

This is not hardware attestation, a remote quorum, or protection against an
attacker who can replace/roll back the database and application together.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
from blake3 import blake3
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from gateone.verifier.pqc import MLDSA87Verifier


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _blake3_512(value: bytes) -> str:
    return blake3(value).hexdigest(length=64)


class ProductionTrustStore:
    """Concrete trust callbacks backed by a transactionally updated SQLite store."""

    def __init__(self, database: Path | str) -> None:
        self.path = Path(database).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._initialize()

    @contextmanager
    def _connection(self):
        db = self._connect()
        try:
            yield db
        finally:
            db.close()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _initialize(self) -> None:
        with self._connection() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS actor_keys_v3(
                    actor TEXT PRIMARY KEY,
                    public_key_b64 TEXT NOT NULL,
                    enabled INTEGER NOT NULL CHECK(enabled IN (0,1))
                );
                CREATE TABLE IF NOT EXISTS genesis_parents_v3(
                    parent_hash TEXT PRIMARY KEY CHECK(length(parent_hash)=128)
                );
                CREATE TABLE IF NOT EXISTS policy_epoch(
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    epoch INTEGER NOT NULL CHECK(epoch>=0)
                );
                CREATE TABLE IF NOT EXISTS approvals_v3(
                    approval_id TEXT PRIMARY KEY,
                    actor TEXT NOT NULL,
                    target TEXT NOT NULL,
                    intent TEXT NOT NULL,
                    digest TEXT NOT NULL CHECK(length(digest)=128),
                    enabled INTEGER NOT NULL CHECK(enabled IN (0,1))
                );
                CREATE TABLE IF NOT EXISTS consumed_envelopes_v3(
                    envelope_id TEXT PRIMARY KEY,
                    digest TEXT NOT NULL CHECK(length(digest)=128),
                    consumed_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS consumed_receipts_v2(
                    authorization_id TEXT NOT NULL,
                    audience TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    task_digest TEXT NOT NULL CHECK(length(task_digest)=128),
                    expires_at TEXT NOT NULL,
                    consumed_at TEXT NOT NULL,
                    PRIMARY KEY(authorization_id, audience)
                );
                CREATE TABLE IF NOT EXISTS denial_events_v3(
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE
                );
            """)
            db.execute(
                "INSERT OR IGNORE INTO policy_epoch(singleton, epoch) VALUES(1, 0)"
            )

    # Owner-only provisioning API. Do not expose these methods to providers.
    def provision_actor(self, actor: str, public_key_b64: str) -> None:
        if not actor.strip():
            raise ValueError("actor is required")
        raw = base64.b64decode(public_key_b64, validate=True)
        # Genesis v3 actor signatures use ML-DSA-87, not Ed25519.
        # FIPS 204 ML-DSA-87 public keys are exactly 2592 bytes.
        if len(raw) != 2592:
            raise ValueError("ML-DSA-87 public key must be 2592 bytes")
        with self._connection() as db:
            db.execute(
                """INSERT INTO actor_keys_v3(actor, public_key_b64, enabled) VALUES(?,?,1)
                   ON CONFLICT(actor) DO UPDATE SET public_key_b64=excluded.public_key_b64,
                   enabled=1""",
                (actor, public_key_b64),
            )

    def disable_actor(self, actor: str) -> None:
        with self._connection() as db:
            db.execute("UPDATE actor_keys_v3 SET enabled=0 WHERE actor=?", (actor,))

    def provision_parent(self, parent_hash: str) -> None:
        self._require_digest(parent_hash, "parent_hash")
        with self._connection() as db:
            db.execute("INSERT OR IGNORE INTO genesis_parents_v3(parent_hash) VALUES(?)", (parent_hash,))

    def set_policy_epoch(self, epoch: int) -> None:
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
            raise ValueError("policy epoch must be a non-negative integer")
        with self._connection() as db:
            row = db.execute("SELECT epoch FROM policy_epoch WHERE singleton=1").fetchone()
            if row is None or epoch < row["epoch"]:
                raise ValueError("policy epoch cannot move backwards")
            db.execute("UPDATE policy_epoch SET epoch=? WHERE singleton=1", (epoch,))

    def provision_approval(
        self, approval_id: str, actor: str, target: str, intent: str, digest: str
    ) -> None:
        if not all(isinstance(v, str) and v.strip() for v in (approval_id, actor, target, intent)):
            raise ValueError("approval binding fields are required")
        self._require_digest(digest, "approval digest")
        with self._connection() as db:
            db.execute(
                """INSERT INTO approvals_v3(approval_id,actor,target,intent,digest,enabled)
                   VALUES(?,?,?,?,?,1)""",
                (approval_id, actor, target, intent, digest),
            )

    @staticmethod
    def _require_digest(value: str, label: str) -> None:
        if not isinstance(value, str) or len(value) != 128:
            raise ValueError(f"{label} must be a 128-character BLAKE3-512 digest")
        try:
            bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError(f"{label} must be hexadecimal") from exc

    # Callback contracts consumed by authorize_genesis_envelope.
    def verify_signature(self, actor: str, digest_bytes: bytes, signature_b64: str) -> bool:
        try:
            with self._connection() as db:
                row = db.execute(
                    "SELECT public_key_b64 FROM actor_keys_v3 WHERE actor=? AND enabled=1",
                    (actor,),
                ).fetchone()
            if row is None or len(digest_bytes) != 64:
                return False
            result = MLDSA87Verifier().verify(
                payload=digest_bytes,
                signature_b64=signature_b64,
                public_key_b64=row["public_key_b64"],
            )
            return result.available is True and result.verified is True
        except (ValueError, TypeError, sqlite3.Error):
            return False

    def verify_parent(self, parent_hash: str) -> bool:
        try:
            self._require_digest(parent_hash, "parent_hash")
            with self._connection() as db:
                return db.execute(
                    "SELECT 1 FROM genesis_parents_v3 WHERE parent_hash=?", (parent_hash,)
                ).fetchone() is not None
        except (ValueError, sqlite3.Error):
            return False

    def verify_policy_epoch(self, epoch: int) -> bool:
        if isinstance(epoch, bool) or not isinstance(epoch, int):
            return False
        try:
            with self._connection() as db:
                row = db.execute(
                    "SELECT epoch FROM policy_epoch WHERE singleton=1"
                ).fetchone()
            return row is not None and row["epoch"] == epoch
        except sqlite3.Error:
            return False

    def verify_approval(
        self, approval_id: str, actor: str, target: str, intent: str, digest: str
    ) -> bool:
        try:
            with self._connection() as db:
                row = db.execute(
                    """SELECT 1 FROM approvals_v3 WHERE approval_id=? AND actor=?
                       AND target=? AND intent=? AND digest=? AND enabled=1""",
                    (approval_id, actor, target, intent, digest),
                ).fetchone()
            return row is not None
        except sqlite3.Error:
            return False

    def reserve_replay(self, envelope_id: str, digest: str) -> bool:
        if not isinstance(envelope_id, str) or not envelope_id.strip():
            return False
        try:
            self._require_digest(digest, "envelope digest")
            with self._connection() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """INSERT INTO consumed_envelopes_v3(envelope_id,digest,consumed_at)
                       VALUES(?,?,?)""",
                    (envelope_id, digest, datetime.now(timezone.utc).isoformat()),
                )
                db.execute("COMMIT")
            return True
        except sqlite3.IntegrityError:
            return False
        except (ValueError, sqlite3.Error):
            return False

    def consume_authorization_receipt(
        self,
        *,
        authorization_id: str,
        audience: str,
        task_id: str,
        task_digest: str,
        expires_at: str,
        now: datetime | None = None,
    ) -> bool:
        """Atomically consume one verified receipt per authorization/audience."""
        if not all(isinstance(value, str) and value.strip() for value in (
            authorization_id, audience, task_id, expires_at
        )):
            return False
        try:
            self._require_digest(task_digest, "task_digest")
            expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            current = now or datetime.now(timezone.utc)
            if expiry.tzinfo is None or current.tzinfo is None:
                return False
            if expiry.astimezone(timezone.utc) <= current.astimezone(timezone.utc):
                return False
            consumed_at = current.astimezone(timezone.utc).isoformat()
            with self._connection() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """INSERT INTO consumed_receipts_v2(
                           authorization_id,audience,task_id,task_digest,expires_at,consumed_at
                       ) VALUES(?,?,?,?,?,?)""",
                    (authorization_id, audience, task_id, task_digest, expires_at, consumed_at),
                )
                db.execute("COMMIT")
            return True
        except sqlite3.IntegrityError:
            self.record_denial({
                "event": "gate.authorization.receipt_replay",
                "envelope_id": task_id,
                "envelope_digest": task_digest,
                "actor": audience,
                "target": authorization_id,
                "reason": "authorization_id already consumed for audience",
            })
            return False
        except (ValueError, TypeError, sqlite3.Error):
            return False

    def record_denial(self, event: Mapping[str, Any]) -> None:
        """Persist a hash-chained denial receipt; never store signatures or secrets."""
        safe = {
            "event": str(event.get("event", "genesis.envelope.rejected")),
            "envelope_id": str(event.get("envelope_id", "")),
            "envelope_digest": str(event.get("envelope_digest", "")),
            "reason": str(event.get("reason", "unspecified")),
            "actor": str(event.get("actor", "")),
            "target": str(event.get("target", "")),
            "result": "DENY",
        }
        payload = _canonical(safe).decode("utf-8")
        created = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            previous = db.execute(
                "SELECT event_hash FROM denial_events_v3 ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            previous_hash = previous["event_hash"] if previous else "0" * 128
            event_hash = _blake3_512(_canonical({
                "created_at": created,
                "payload": safe,
                "previous_hash": previous_hash,
            }))
            db.execute(
                """INSERT INTO denial_events_v3(created_at,payload_json,previous_hash,event_hash)
                   VALUES(?,?,?,?)""",
                (created, payload, previous_hash, event_hash),
            )
            db.execute("COMMIT")

    def verify_denial_chain(self) -> bool:
        try:
            with self._connection() as db:
                rows = db.execute(
                    "SELECT created_at,payload_json,previous_hash,event_hash "
                    "FROM denial_events_v3 ORDER BY sequence"
                ).fetchall()
            previous = "0" * 128
            for row in rows:
                payload = json.loads(row["payload_json"])
                expected = _blake3_512(_canonical({
                    "created_at": row["created_at"],
                    "payload": payload,
                    "previous_hash": previous,
                }))
                if row["previous_hash"] != previous or row["event_hash"] != expected:
                    return False
                if payload.get("result") != "DENY":
                    return False
                previous = expected
            return True
        except (sqlite3.Error, ValueError, TypeError, json.JSONDecodeError):
            return False

    def callbacks(self) -> dict[str, Any]:
        """Return exact keyword callbacks for authorize_genesis_envelope()."""
        return {
            "signature_verifier": self.verify_signature,
            "parent_hash_verifier": self.verify_parent,
            "policy_epoch_verifier": self.verify_policy_epoch,
            "approval_verifier": self.verify_approval,
            "replay_guard": self.reserve_replay,
            "evidence_recorder": self.record_denial,
        }
