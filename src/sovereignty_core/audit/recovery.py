"""Independent BLAKE3/Merkle recovery receipts for persistent SCAR journals.

Recovery never edits or truncates historical SCAR records. It verifies a locked
journal snapshot, appends a signed recovery event through the existing SCAR
ledger, and emits a separately signed receipt. The recovery signer is a
GateOne-managed software Ed25519 key; it is not an OpenAI identity, a device
root key, or a hardware/PQC key.
"""
from __future__ import annotations

import os
import secrets
import stat
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from blake3 import blake3
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sia.utils.canonical import canonical_bytes
from sovereignty_core.audit.persistent_scar import PersistentSCARLedger
from sovereignty_core.audit.scar import SCARActor, SCAREvent
from sovereignty_core.identity.root_of_trust import RootOfTrust, SoftwareTrustBackend


HASH_ALGORITHM = "BLAKE3-512"
MERKLE_ALGORITHM = "BLAKE3-512-SCAR-MERKLE-v1"
SIGNATURE_ALGORITHM = "Ed25519"
RECOVERY_EVENT_TYPE = "SCAR_RECOVERY_VERIFIED"
_KEY_BYTES = 32
_DIGEST_BYTES = 64


class RecoveryError(RuntimeError):
    """Raised when SCAR recovery cannot be verified or durably recorded."""


@dataclass(frozen=True)
class RecoveryReceipt:
    """Signed, portable proof of a verified SCAR recovery operation."""

    version: int
    operation: str
    hash_algorithm: str
    merkle_algorithm: str
    signature_algorithm: str
    source_journal_digest: str
    source_merkle_root: str
    source_event_count: int
    final_journal_digest: str
    recovery_event_sequence: int
    recovery_event_hash: str
    recovery_key_id: str
    recovery_public_key: str
    created_at: str
    signature: str

    def signing_document(self) -> dict[str, Any]:
        """Return the canonical receipt fields covered by the signature."""
        return {
            "version": self.version,
            "operation": self.operation,
            "hash_algorithm": self.hash_algorithm,
            "merkle_algorithm": self.merkle_algorithm,
            "signature_algorithm": self.signature_algorithm,
            "source_journal_digest": self.source_journal_digest,
            "source_merkle_root": self.source_merkle_root,
            "source_event_count": self.source_event_count,
            "final_journal_digest": self.final_journal_digest,
            "recovery_event_sequence": self.recovery_event_sequence,
            "recovery_event_hash": self.recovery_event_hash,
            "recovery_key_id": self.recovery_key_id,
            "recovery_public_key": self.recovery_public_key,
            "created_at": self.created_at,
        }

    def to_dict(self) -> dict[str, Any]:
        """Return the complete public receipt; never includes private key data."""
        return {**self.signing_document(), "signature": self.signature}


class SCARRootKeyStore:
    """Persist the stable local root secret used to sign and verify SCAR events.

    The key is created before the first event and must be backed up under the
    deployment's protected recovery procedure. If an older journal was signed
    with a different ephemeral key, this new key cannot authenticate it.
    """

    def __init__(self, secret_path: str | os.PathLike[str]) -> None:
        self.path = Path(secret_path).expanduser().absolute()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if stat.S_IMODE(self.path.parent.stat().st_mode) & 0o077:
            raise RecoveryError("SCAR root-key directory must not grant group/other access.")
        self._secret = self._load_or_create()
        self._root = RootOfTrust(SoftwareTrustBackend(self._secret))

    def _read_secret(self) -> bytes:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(self.path, flags)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise RecoveryError("SCAR root-key path is not a regular file.")
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise RecoveryError("SCAR root-key permissions must be 0600.")
            raw = os.read(fd, 33)
        finally:
            os.close(fd)
        if len(raw) != 32:
            raise RecoveryError("SCAR root key has an invalid length.")
        return raw

    def _load_or_create(self) -> bytes:
        try:
            return self._read_secret()
        except FileNotFoundError:
            pass
        secret = secrets.token_bytes(32)
        fd, temporary_name = tempfile.mkstemp(prefix=".scar-root.", dir=self.path.parent)
        temporary = Path(temporary_name)
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(secret)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("SCAR root-key write made no forward progress")
                view = view[written:]
            os.fsync(fd)
            os.close(fd)
            fd = -1
            try:
                os.link(temporary, self.path)
            except FileExistsError:
                pass
            _fsync_directory(self.path.parent)
        finally:
            if fd >= 0:
                os.close(fd)
            try:
                temporary.unlink()
            except OSError:
                pass
        return self._read_secret()

    @property
    def root_of_trust(self) -> RootOfTrust:
        """Return the stable RootOfTrust bound to this persisted secret."""
        return self._root

    @property
    def identity_id(self) -> str:
        """Return the stable public identity derived from the persisted root."""
        return self._root.identity.identity_id


def open_persistent_scar(
    *,
    identity_id: str,
    storage_path: str | os.PathLike[str],
    root_key_path: str | os.PathLike[str],
) -> PersistentSCARLedger:
    """Open a persistent SCAR ledger using its stable local root key.

    Use this factory for new journals and restarts. Supply the original
    root_key_path for existing journals; a newly generated key will correctly
    reject events signed by an unknown prior key.
    """
    root_store = SCARRootKeyStore(root_key_path)
    return PersistentSCARLedger(
        identity_id=identity_id,
        root_of_trust=root_store.root_of_trust,
        storage_path=storage_path,
    )


class RecoveryKeyStore:
    """Create or load a persistent software Ed25519 recovery signing key.

    The private key is stored unencrypted in a 0600 file inside a 0700
    directory. This is a software fallback, not HSM protection. Production
    hardware-backed deployments should inject a dedicated signer adapter.
    """

    def __init__(self, private_key_path: str | os.PathLike[str]) -> None:
        self.path = Path(private_key_path).expanduser().absolute()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        parent_mode = stat.S_IMODE(self.path.parent.stat().st_mode)
        if parent_mode & 0o077:
            raise RecoveryError("Recovery key directory must not grant group/other access.")
        self._private_key = self._load_or_create()

    def _load_or_create(self) -> Ed25519PrivateKey:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(self.path, flags)
        except FileNotFoundError:
            return self._create()
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise RecoveryError("Recovery key path is not a regular file.")
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise RecoveryError("Recovery private key permissions must be 0600.")
            raw = os.read(fd, _KEY_BYTES + 1)
        finally:
            os.close(fd)
        if len(raw) != _KEY_BYTES:
            raise RecoveryError("Recovery private key has an invalid length.")
        try:
            return Ed25519PrivateKey.from_private_bytes(raw)
        except ValueError as exc:
            raise RecoveryError("Recovery private key cannot be loaded.") from exc

    def _create(self) -> Ed25519PrivateKey:
        private_key = Ed25519PrivateKey.generate()
        raw = private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(self.path, flags, 0o600)
        except FileExistsError:
            return self._load_or_create()
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(raw)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("recovery key write made no forward progress")
                view = view[written:]
            os.fsync(fd)
        except Exception:
            os.close(fd)
            try:
                self.path.unlink()
            except OSError:
                pass
            raise
        else:
            os.close(fd)
        _fsync_directory(self.path.parent)
        return private_key

    @property
    def public_key_bytes(self) -> bytes:
        """Return the raw Ed25519 public key."""
        return self._private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    @property
    def key_id(self) -> str:
        """Return a BLAKE3-512 fingerprint of the public recovery key."""
        return _digest(self.public_key_bytes)

    def sign(self, payload: bytes) -> str:
        """Sign canonical receipt bytes using the persisted recovery key."""
        return self._private_key.sign(payload).hex()


class SCARRecoveryAuthority:
    """Verify persistent SCAR, append a recovery event, and sign a receipt."""

    def __init__(self, key_store: RecoveryKeyStore) -> None:
        self._keys = key_store

    def recover(
        self,
        ledger: PersistentSCARLedger,
        *,
        receipt_path: str | os.PathLike[str],
    ) -> RecoveryReceipt:
        """Verify a journal snapshot and durably record its recovery evidence.

        A repeated call is idempotent: an existing recovery event for the same
        source digest and recovery key is reused instead of appended again.
        """
        if not isinstance(ledger, PersistentSCARLedger):
            raise TypeError("SCAR recovery requires PersistentSCARLedger.")
        try:
            source_bytes, source_events = ledger.verified_snapshot()
        except Exception as exc:
            raise RecoveryError(
                f"SCAR recovery verification failed; journal left unchanged: {exc}"
            ) from exc

        source_digest = _digest(source_bytes)
        source_root = _merkle_root(source_events)
        recovery_event = self._find_prior_recovery(
            source_bytes, source_events
        )

        if recovery_event is None:
            metadata = {
                "recovery_version": 1,
                "hash_algorithm": HASH_ALGORITHM,
                "source_journal_digest": source_digest,
                "merkle_algorithm": MERKLE_ALGORITHM,
                "source_merkle_root": source_root,
                "source_event_count": len(source_events),
                "recovery_key_id": self._keys.key_id,
                "recovery_public_key": self._keys.public_key_bytes.hex(),
            }
            try:
                recovery_event = ledger.append_event(
                    RECOVERY_EVENT_TYPE,
                    actor=SCARActor.DEVICE,
                    metadata=metadata,
                )
            except Exception as exc:
                raise RecoveryError(
                    f"Recovery event could not be appended to SCAR: {exc}"
                ) from exc
        else:
            metadata = recovery_event.metadata
            source_root = str(metadata["source_merkle_root"])
            source_digest = str(metadata["source_journal_digest"])

        try:
            ledger.reload()
            if ledger.verify_integrity() is not True:
                raise RecoveryError("SCAR integrity failed after recovery append.")
            final_bytes = ledger.storage_path.read_bytes()
        except Exception as exc:
            if isinstance(exc, RecoveryError):
                raise
            raise RecoveryError(f"Post-recovery journal verification failed: {exc}") from exc

        unsigned = {
            "version": 1,
            "operation": "SCAR_RECOVERY_VERIFIED",
            "hash_algorithm": HASH_ALGORITHM,
            "merkle_algorithm": MERKLE_ALGORITHM,
            "signature_algorithm": SIGNATURE_ALGORITHM,
            "source_journal_digest": source_digest,
            "source_merkle_root": source_root,
            "source_event_count": int(metadata["source_event_count"]),
            "final_journal_digest": _digest(final_bytes),
            "recovery_event_sequence": recovery_event.sequence,
            "recovery_event_hash": recovery_event.event_hash,
            "recovery_key_id": self._keys.key_id,
            "recovery_public_key": self._keys.public_key_bytes.hex(),
            "created_at": _utc_now(),
        }
        signature = self._keys.sign(canonical_bytes(unsigned))
        receipt = RecoveryReceipt(**unsigned, signature=signature)
        _atomic_write(Path(receipt_path).expanduser().absolute(),
                      canonical_bytes(receipt.to_dict()) + b"\n")
        return receipt

    def _find_prior_recovery(
        self, source_bytes: bytes, events: tuple[SCAREvent, ...]
    ) -> SCAREvent | None:
        if not events:
            return None
        event = events[-1]
        metadata = event.metadata
        if (
            event.event_type != RECOVERY_EVENT_TYPE
            or not isinstance(metadata, Mapping)
            or metadata.get("recovery_key_id") != self._keys.key_id
        ):
            return None
        # Reconstruct the exact journal prefix that existed before this event.
        # Reuse it only when the recorded source digest matches that prefix.
        prefix = b"".join(
            canonical_bytes(item.to_dict()) + b"\n" for item in events[:-1]
        )
        if (
            metadata.get("source_journal_digest") == _digest(prefix)
            and source_bytes == prefix + canonical_bytes(event.to_dict()) + b"\n"
        ):
            return event
        return None


def verify_recovery_receipt(
    receipt: RecoveryReceipt | Mapping[str, Any],
    *,
    trusted_public_key: bytes,
) -> bool:
    """Verify a receipt against a separately trusted, pinned public key.

    The embedded public key alone is not a trust anchor. Callers must supply
    the public key obtained from their independently trusted registry.
    """
    try:
        if isinstance(receipt, RecoveryReceipt):
            document = receipt.signing_document()
            signature = receipt.signature
        else:
            document = {key: value for key, value in receipt.items() if key != "signature"}
            signature = str(receipt["signature"])
        if len(trusted_public_key) != 32:
            return False
        embedded = bytes.fromhex(str(document["recovery_public_key"]))
        if embedded != trusted_public_key:
            return False
        expected_key_id = _digest(trusted_public_key)
        if document["recovery_key_id"] != expected_key_id:
            return False
        Ed25519PublicKey.from_public_bytes(trusted_public_key).verify(
            bytes.fromhex(signature), canonical_bytes(document)
        )
        return True
    except Exception:
        return False


def _digest(data: bytes) -> str:
    """Return a 512-bit BLAKE3 XOF digest as lowercase hexadecimal."""
    return blake3(data).hexdigest(length=_DIGEST_BYTES)


def _merkle_root(events: tuple[SCAREvent, ...]) -> str:
    """Build a domain-separated BLAKE3-512 Merkle root over ordered SCAR events."""
    if not events:
        return _digest(b"SCAR-RECOVERY-EMPTY-v1")
    level = [
        _digest(b"SCAR-RECOVERY-LEAF-v1\x00" + canonical_bytes(event.to_dict()))
        for event in events
    ]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [
            _digest(
                b"SCAR-RECOVERY-NODE-v1\x00"
                + bytes.fromhex(level[index])
                + bytes.fromhex(level[index + 1])
            )
            for index in range(0, len(level), 2)
        ]
    return level[0]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    fd = os.open(path, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(content)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("receipt write made no forward progress")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temporary, path)
        _fsync_directory(path.parent)
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            temporary.unlink()
        except OSError:
            pass
        raise
