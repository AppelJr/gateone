"""Crash-durable, restart-verifiable SCAR journal.

The journal is a local append-only JSONL file. Every record is already signed
and hash-chained by SCARLedger; this adapter persists the exact canonical event
before reporting append success. POSIX advisory locking serializes writers
across processes. Corrupt, partial, non-canonical, or unverifiable journals
fail closed and are never silently repaired or truncated.
"""
from __future__ import annotations

import fcntl
import json
import os
import stat
from pathlib import Path
from typing import Any

from sia.utils.canonical import canonical_bytes
from sovereignty_core.audit.scar import (
    SCARActor,
    SCARLedger,
    SCARLedgerError,
    SCAREvent,
    BLAKE3_HASH_PROFILE,
    SHA3_HASH_PROFILE,
)
from sovereignty_core.identity.root_of_trust import RootOfTrust


_LEGACY_REQUIRED_FIELDS = {
    "sequence", "event_id", "event_type", "timestamp", "identity_id",
    "actor", "capability_id", "memory_hash", "previous_event_hash",
    "metadata", "signature", "event_hash",
}
_BLAKE3_REQUIRED_FIELDS = _LEGACY_REQUIRED_FIELDS | {"hash_algorithm"}
_MAX_RECORD_BYTES = 1_048_576


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


class PersistentSCARLedger(SCARLedger):
    """SCARLedger backed by a durable, append-only local journal.

    The caller must provide a stable RootOfTrust whose signing key survives
    process restarts. This class does not persist or export private keys.
    """

    def __init__(
        self,
        *,
        identity_id: str,
        root_of_trust: RootOfTrust,
        storage_path: str | os.PathLike[str],
    ) -> None:
        super().__init__(identity_id=identity_id, root_of_trust=root_of_trust)
        self._storage_path = Path(storage_path).expanduser().absolute()
        self._lock_path = self._storage_path.with_name(
            self._storage_path.name + ".lock"
        )
        self._storage_path.parent.mkdir(parents=True, exist_ok=True)
        self.reload()

    @property
    def events(self):
        """Return the latest verified on-disk snapshot."""
        self.reload()
        return super().events

    def get_merkle_root(self, algorithm: str = "BLAKE3-512"):
        self.reload()
        return super().get_merkle_root(algorithm=algorithm)

    def prove_event(self, index: int, algorithm: str = "BLAKE3-512"):
        self.reload()
        return super().prove_event(index, algorithm=algorithm)

    def attest_merkle_root(
        self, *, created_at: str | None = None, algorithm: str = "BLAKE3-512"
    ):
        self.reload()
        return super().attest_merkle_root(created_at=created_at, algorithm=algorithm)

    def export_audit_bundle(self):
        self.reload()
        return super().export_audit_bundle()

    @property
    def storage_path(self) -> Path:
        return self._storage_path

    def _locked(self):
        """Return a context manager holding an exclusive process lock."""
        return _JournalLock(self._lock_path)

    def reload(self) -> None:
        """Reload and cryptographically verify the complete durable journal."""
        with self._locked():
            self._reload_unlocked()

    def verified_snapshot(self) -> tuple[bytes, tuple[SCAREvent, ...]]:
        """Return journal bytes and events from one locked, verified snapshot."""
        with self._locked():
            self._reload_unlocked()
            if not super().verify_integrity():
                raise SCARLedgerError("SCAR journal integrity verification failed.")
            try:
                raw = self._storage_path.read_bytes()
            except FileNotFoundError:
                raw = b""
            except OSError as exc:
                raise SCARLedgerError(f"SCAR journal cannot be read: {exc}") from exc
            return raw, tuple(self._events)

    def _reload_unlocked(self) -> None:
        try:
            raw = self._storage_path.read_bytes()
        except FileNotFoundError:
            self._events = []
            return
        except OSError as exc:
            raise SCARLedgerError(f"SCAR journal cannot be read: {exc}") from exc

        restored: list[SCAREvent] = []
        if raw and not raw.endswith(b"\n"):
            raise SCARLedgerError("SCAR journal ends with an incomplete record.")
        for line_number, line in enumerate(raw.splitlines(), start=1):
            if not line or len(line) > _MAX_RECORD_BYTES:
                raise SCARLedgerError(
                    f"SCAR journal record {line_number} is empty or exceeds the size limit."
                )
            try:
                document = json.loads(
                    line.decode("utf-8"), object_pairs_hook=_unique_object
                )
                if not isinstance(document, dict):
                    raise ValueError("record must be a JSON object")
                if set(document) == _LEGACY_REQUIRED_FIELDS:
                    hash_algorithm = "SHA3-512"
                elif set(document) == _BLAKE3_REQUIRED_FIELDS:
                    hash_algorithm = document["hash_algorithm"]
                    if hash_algorithm != "BLAKE3-512":
                        raise ValueError("new SCAR records must declare BLAKE3-512")
                else:
                    raise ValueError("record fields do not match a supported SCAR event schema")
                if canonical_bytes(document) != line:
                    raise ValueError("record is not canonical JSON")
                event = SCAREvent(
                    sequence=document["sequence"],
                    event_id=document["event_id"],
                    event_type=document["event_type"],
                    timestamp=document["timestamp"],
                    identity_id=document["identity_id"],
                    actor=SCARActor(document["actor"]),
                    capability_id=document["capability_id"],
                    memory_hash=document["memory_hash"],
                    previous_event_hash=document["previous_event_hash"],
                    metadata=document["metadata"],
                    signature=document["signature"],
                    event_hash=document["event_hash"],
                    hash_algorithm=hash_algorithm,
                )
            except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
                raise SCARLedgerError(
                    f"SCAR journal record {line_number} is invalid: {exc}"
                ) from exc
            restored.append(event)

        self._events = restored
        if not super().verify_integrity():
            self._events = []
            raise SCARLedgerError(
                "SCAR journal signature, identity, sequence, or hash-chain verification failed."
            )

    def append_event(
        self,
        event_type: str,
        *,
        actor: SCARActor | str,
        capability_id: str | None = None,
        memory_hash: str | None = None,
        metadata: dict[str, Any] | None = None,
        timestamp: str | None = None,
    ) -> SCAREvent:
        """Persist a signed event and fsync it before returning success."""
        with self._locked():
            self._reload_unlocked()
            event = super().append_event(
                event_type,
                actor=actor,
                capability_id=capability_id,
                memory_hash=memory_hash,
                metadata=metadata,
                timestamp=timestamp,
            )
            encoded = canonical_bytes(event.to_dict()) + b"\n"
            if len(encoded) > _MAX_RECORD_BYTES:
                self._events.pop()
                raise SCARLedgerError("SCAR event exceeds the journal record size limit.")

            fd = None
            try:
                flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                fd = os.open(self._storage_path, flags, 0o600)
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise SCARLedgerError("SCAR journal path is not a regular file.")
                view = memoryview(encoded)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError("journal append made no forward progress")
                    view = view[written:]
                os.fsync(fd)
                if not self._storage_path.parent.exists():
                    raise SCARLedgerError("SCAR journal parent directory disappeared.")
                directory_flags = os.O_RDONLY
                if hasattr(os, "O_DIRECTORY"):
                    directory_flags |= os.O_DIRECTORY
                directory_fd = os.open(self._storage_path.parent, directory_flags)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
                self._reload_unlocked()
                if (
                    not super().verify_integrity()
                    or not self._events
                    or self._events[-1].event_hash != event.event_hash
                ):
                    raise SCARLedgerError("SCAR journal read-back verification failed.")
            except Exception as exc:
                if self._events and self._events[-1].event_hash == event.event_hash:
                    self._events.pop()
                if isinstance(exc, SCARLedgerError):
                    raise
                raise SCARLedgerError(
                    f"SCAR event was not durably committed: {type(exc).__name__}: {exc}"
                ) from exc
            finally:
                if fd is not None:
                    os.close(fd)
            return event

    def verify_integrity(self) -> bool:
        """Verify the latest on-disk journal, not merely this process snapshot."""
        try:
            self.reload()
        except SCARLedgerError:
            return False
        return super().verify_integrity()


class _JournalLock:
    """Small POSIX advisory lock shared by all writers to one journal."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._fd: int | None = None

    def __enter__(self) -> "_JournalLock":
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            self._fd = os.open(self._path, flags, 0o600)
            if not stat.S_ISREG(os.fstat(self._fd).st_mode):
                raise SCARLedgerError("SCAR lock path is not a regular file.")
            fcntl.flock(self._fd, fcntl.LOCK_EX)
            return self
        except Exception:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None
            raise

    def __exit__(self, exc_type, exc, traceback) -> None:
        if self._fd is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            finally:
                os.close(self._fd)
                self._fd = None
