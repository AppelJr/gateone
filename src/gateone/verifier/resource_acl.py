"""Owner-rooted resource-compartment grants and fail-closed ACL enforcement.

Caller input is never an authority object. The resolver fetches signed grants
from the owner-controlled registry and verifies the RootOfTrust signature
before the ACL evaluates exact resource and compartment bindings.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Iterator, Protocol

from sia.utils.canonical import canonical_bytes
from sovereignty_core.identity.root_of_trust import RootOfTrust, SignedObject


MAX_GRANT_LIFETIME = timedelta(hours=4)
ALLOWED_ACTIONS = frozenset({"read", "write", "execute", "admin"})


class GrantError(ValueError):
    """Base class for invalid, missing, or untrusted resource grants."""


class GrantNotFound(GrantError):
    """The owner-controlled registry has no such grant."""


class GrantIntegrityError(GrantError):
    """A registry record failed signature, signer, or schema verification."""


@dataclass(frozen=True)
class ResourceGrant:
    grant_id: str
    subject: str
    audience: str
    compartment: str
    resource_id: str
    actions: tuple[str, ...]
    issued_at: str
    expires_at: str
    policy_version: str

    def payload(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "subject": self.subject,
            "audience": self.audience,
            "compartment": self.compartment,
            "resource_id": self.resource_id,
            "actions": list(self.actions),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "policy_version": self.policy_version,
        }

    @classmethod
    def from_payload(cls, value: dict[str, Any]) -> "ResourceGrant":
        required = {
            "grant_id", "subject", "audience", "compartment", "resource_id",
            "actions", "issued_at", "expires_at", "policy_version",
        }
        if not isinstance(value, dict) or set(value) != required:
            raise GrantIntegrityError("Grant schema must contain exactly the required fields.")
        actions = value["actions"]
        if not isinstance(actions, list) or not actions or any(
            not isinstance(action, str) or action not in ALLOWED_ACTIONS for action in actions
        ):
            raise GrantIntegrityError("Grant actions must be a non-empty list from the closed action set.")
        if len(set(actions)) != len(actions):
            raise GrantIntegrityError("Duplicate grant actions are not permitted.")
        strings = ("grant_id", "subject", "audience", "compartment", "resource_id",
                   "issued_at", "expires_at", "policy_version")
        if any(not isinstance(value[key], str) or not value[key].strip() for key in strings):
            raise GrantIntegrityError("Grant identifiers, bindings, timestamps, and policy version are required.")
        if any("*" in value[key] for key in ("subject", "audience", "compartment", "resource_id")):
            raise GrantIntegrityError("Wildcard grant bindings are prohibited.")
        issued = _parse_utc(value["issued_at"])
        expires = _parse_utc(value["expires_at"])
        if expires <= issued:
            raise GrantIntegrityError("Grant expiry must be after issue time.")
        if expires - issued > MAX_GRANT_LIFETIME:
            raise GrantIntegrityError("Grant lifetime exceeds the four-hour maximum.")
        return cls(
            grant_id=value["grant_id"], subject=value["subject"], audience=value["audience"],
            compartment=value["compartment"], resource_id=value["resource_id"],
            actions=tuple(actions), issued_at=value["issued_at"], expires_at=value["expires_at"],
            policy_version=value["policy_version"],
        )


@dataclass(frozen=True)
class SignedResourceGrant:
    grant: ResourceGrant
    signed: SignedObject

    def to_record(self) -> str:
        return json.dumps(
            {"grant": self.grant.payload(), "signed": asdict(self.signed)},
            sort_keys=True, separators=(",", ":"),
        )

    @classmethod
    def from_record(cls, record: str) -> "SignedResourceGrant":
        try:
            document = json.loads(record)
            if set(document) != {"grant", "signed"} or set(document["signed"]) != {
                "payload_hash", "signature", "signer", "timestamp", "algorithm"
            }:
                raise ValueError("unexpected envelope fields")
            grant = ResourceGrant.from_payload(document["grant"])
            signed = SignedObject(**document["signed"])
            return cls(grant, signed)
        except (KeyError, TypeError, json.JSONDecodeError, ValueError) as exc:
            if isinstance(exc, GrantError):
                raise
            raise GrantIntegrityError(f"Malformed registry record: {exc}") from exc


class OwnerGrantRegistry(Protocol):
    """Owner-controlled durable source of signed grants; never caller input."""

    def put(self, signed_grant: SignedResourceGrant) -> None: ...
    def get(self, grant_id: str) -> SignedResourceGrant: ...


class SQLiteOwnerGrantRegistry:
    """Local owner-controlled registry with insert-only grant identifiers.

    The database directory must be protected by the operating-system owner.
    This adapter enforces restrictive file permissions but does not claim
    hardware isolation or protect against compromise of the owning account.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.path.parent, 0o700)
        with self._connect() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS resource_grants ("
                "grant_id TEXT PRIMARY KEY, record TEXT NOT NULL)"
            )
        os.chmod(self.path, 0o600)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a SQLite connection and always close it on context exit."""
        connection = sqlite3.connect(self.path, timeout=5.0)
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=FULL")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def put(self, signed_grant: SignedResourceGrant) -> None:
        with self._connect() as connection:
            try:
                connection.execute(
                    "INSERT INTO resource_grants(grant_id, record) VALUES (?, ?)",
                    (signed_grant.grant.grant_id, signed_grant.to_record()),
                )
            except sqlite3.IntegrityError as exc:
                raise GrantIntegrityError("Grant identifiers are immutable and cannot be overwritten.") from exc
        os.chmod(self.path, 0o600)

    def get(self, grant_id: str) -> SignedResourceGrant:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT record FROM resource_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
        if row is None:
            raise GrantNotFound("No matching grant exists in the owner-controlled registry.")
        return SignedResourceGrant.from_record(row[0])


class ResourceGrantIssuer:
    """Create grants by signing canonical payloads with the owner RootOfTrust."""

    def __init__(self, root: RootOfTrust, registry: OwnerGrantRegistry) -> None:
        self._root = root
        self._registry = registry

    def issue(self, proposal: dict[str, Any]) -> SignedResourceGrant:
        grant = ResourceGrant.from_payload(proposal)
        signed = self._root.sign(canonical_bytes(grant.payload()))
        if signed.signer != self._root.identity.identity_id:
            raise GrantIntegrityError("Root signer identity mismatch during issuance.")
        envelope = SignedResourceGrant(grant, signed)
        self._registry.put(envelope)
        return envelope


class RootVerifiedGrantResolver:
    """Resolve only registry records whose signature chains to the owner root."""

    def __init__(self, root: RootOfTrust, registry: OwnerGrantRegistry) -> None:
        self._root = root
        self._registry = registry

    def resolve(self, grant_id: str) -> ResourceGrant:
        if not isinstance(grant_id, str) or not grant_id.strip():
            raise GrantNotFound("A grant identifier is required.")
        envelope = self._registry.get(grant_id)
        expected_algorithm = self._root.backend.algorithm
        if envelope.signed.signer != self._root.identity.identity_id:
            raise GrantIntegrityError("Grant signer is not the configured owner/device root.")
        if envelope.signed.algorithm != expected_algorithm:
            raise GrantIntegrityError("Grant signature algorithm does not match the configured root.")
        if not self._root.verify(canonical_bytes(envelope.grant.payload()), envelope.signed):
            raise GrantIntegrityError("Grant signature or payload hash verification failed.")
        # Revalidate timestamps and schema at resolution time; a registry record
        # is not trusted merely because its storage is owner-controlled.
        return ResourceGrant.from_payload(envelope.grant.payload())


def _parse_utc(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise GrantIntegrityError("Grant timestamps must be valid ISO-8601 values.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise GrantIntegrityError("Grant timestamps must include an explicit timezone.")
    return parsed.astimezone(timezone.utc)


class ACLOutcome(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True)
class ACLDecision:
    outcome: ACLOutcome
    reason_code: str
    grant_id: str | None
    policy_version: str | None


@dataclass(frozen=True)
class ResourceRequest:
    subject: str
    audience: str
    compartment: str
    resource_id: str
    action: str
    grant_id: str


class ResourceCompartmentACL:
    """Fail-closed exact-match ACL. Caller data never supplies the grant body."""

    def __init__(self, resolver: RootVerifiedGrantResolver) -> None:
        self._resolver = resolver

    def authorize(self, request: ResourceRequest, *, now: datetime | None = None) -> ACLDecision:
        if request.action not in ALLOWED_ACTIONS:
            return ACLDecision(ACLOutcome.DENY, "ACTION_NOT_ALLOWED", None, None)
        try:
            grant = self._resolver.resolve(request.grant_id)
        except GrantNotFound:
            return ACLDecision(ACLOutcome.DENY, "GRANT_NOT_FOUND", None, None)
        except GrantError:
            return ACLDecision(ACLOutcome.DENY, "GRANT_UNTRUSTED", None, None)

        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            return ACLDecision(ACLOutcome.DENY, "CLOCK_INVALID", grant.grant_id, grant.policy_version)
        issued = _parse_utc(grant.issued_at)
        expires = _parse_utc(grant.expires_at)
        if current.astimezone(timezone.utc) < issued or current.astimezone(timezone.utc) >= expires:
            return ACLDecision(ACLOutcome.DENY, "GRANT_NOT_CURRENT", grant.grant_id, grant.policy_version)
        bindings = (
            (request.subject, grant.subject),
            (request.audience, grant.audience),
            (request.compartment, grant.compartment),
            (request.resource_id, grant.resource_id),
        )
        if any(not supplied or supplied != expected for supplied, expected in bindings):
            return ACLDecision(ACLOutcome.DENY, "EXACT_BINDING_MISMATCH", grant.grant_id, grant.policy_version)
        if request.action not in grant.actions:
            return ACLDecision(ACLOutcome.DENY, "ACTION_NOT_GRANTED", grant.grant_id, grant.policy_version)
        return ACLDecision(ACLOutcome.ALLOW, "EXACT_GRANT_MATCH", grant.grant_id, grant.policy_version)


@dataclass(frozen=True)
class ProtectedResource:
    """Owner-registered resource classification used to force ACL routing."""

    resource_id: str
    audience: str
    compartment: str
    policy_version: str

    def payload(self) -> dict[str, str]:
        return {
            "resource_id": self.resource_id,
            "audience": self.audience,
            "compartment": self.compartment,
            "policy_version": self.policy_version,
        }

    @classmethod
    def from_payload(cls, value: dict[str, Any]) -> "ProtectedResource":
        required = {"resource_id", "audience", "compartment", "policy_version"}
        if not isinstance(value, dict) or set(value) != required:
            raise GrantIntegrityError("Protected-resource schema is invalid.")
        if any(not isinstance(value[k], str) or not value[k].strip() for k in required):
            raise GrantIntegrityError("Protected-resource fields must be non-empty strings.")
        if any("*" in value[k] for k in ("resource_id", "audience", "compartment")):
            raise GrantIntegrityError("Protected-resource bindings cannot contain wildcards.")
        return cls(**value)


@dataclass(frozen=True)
class SignedProtectedResource:
    resource: ProtectedResource
    signed: SignedObject

    def to_record(self) -> str:
        return json.dumps(
            {"resource": self.resource.payload(), "signed": asdict(self.signed)},
            sort_keys=True, separators=(",", ":"),
        )

    @classmethod
    def from_record(cls, record: str) -> "SignedProtectedResource":
        try:
            document = json.loads(record)
            if set(document) != {"resource", "signed"} or set(document["signed"]) != {
                "payload_hash", "signature", "signer", "timestamp", "algorithm"
            }:
                raise ValueError("unexpected protected-resource envelope fields")
            return cls(
                ProtectedResource.from_payload(document["resource"]),
                SignedObject(**document["signed"]),
            )
        except (KeyError, TypeError, json.JSONDecodeError, ValueError) as exc:
            if isinstance(exc, GrantError):
                raise
            raise GrantIntegrityError(f"Malformed protected-resource record: {exc}") from exc


class ProtectedResourceNotRegistered(GrantError):
    """The exact resource identifier is not classified as protected."""


class ProtectedResourceRegistry:
    """Owner-controlled, insert-only registry of root-signed protected resources."""

    def __init__(self, path: str | Path, root: RootOfTrust) -> None:
        self.path = Path(path).expanduser().resolve()
        self._root = root
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.path.parent, 0o700)
        with self._connect() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS protected_resources ("
                "resource_id TEXT PRIMARY KEY, record TEXT NOT NULL)"
            )
        os.chmod(self.path, 0o600)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a SQLite connection and always close it on context exit."""
        connection = sqlite3.connect(self.path, timeout=5.0)
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=FULL")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def register(self, proposal: dict[str, Any]) -> SignedProtectedResource:
        resource = ProtectedResource.from_payload(proposal)
        signed = self._root.sign(canonical_bytes(resource.payload()))
        if signed.signer != self._root.identity.identity_id:
            raise GrantIntegrityError("Protected-resource signer identity mismatch.")
        envelope = SignedProtectedResource(resource, signed)
        with self._connect() as connection:
            try:
                connection.execute(
                    "INSERT INTO protected_resources(resource_id, record) VALUES (?, ?)",
                    (resource.resource_id, envelope.to_record()),
                )
            except sqlite3.IntegrityError as exc:
                raise GrantIntegrityError("Protected-resource registrations are immutable.") from exc
        os.chmod(self.path, 0o600)
        return envelope

    def resolve(self, resource_id: str) -> ProtectedResource:
        if not isinstance(resource_id, str) or not resource_id.strip():
            raise GrantIntegrityError("A canonical resource identifier is required.")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT record FROM protected_resources WHERE resource_id = ?",
                (resource_id,),
            ).fetchone()
        if row is None:
            raise ProtectedResourceNotRegistered("Resource is not registered as protected.")
        envelope = SignedProtectedResource.from_record(row[0])
        if envelope.signed.signer != self._root.identity.identity_id:
            raise GrantIntegrityError("Protected-resource signer is not the configured owner root.")
        if envelope.signed.algorithm != self._root.backend.algorithm:
            raise GrantIntegrityError("Protected-resource signature algorithm mismatch.")
        if not self._root.verify(canonical_bytes(envelope.resource.payload()), envelope.signed):
            raise GrantIntegrityError("Protected-resource signature verification failed.")
        if envelope.resource.resource_id != resource_id:
            raise GrantIntegrityError("Protected-resource registry key does not match its signed payload.")
        return ProtectedResource.from_payload(envelope.resource.payload())
