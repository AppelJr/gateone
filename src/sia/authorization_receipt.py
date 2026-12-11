"""Signed GateOne authorization receipts for downstream policy consumers.

Genesis provenance is not authority. A receipt is issued only after the
GateOne authority decision is ALLOW and a real owner-controlled ML-DSA-87
signer callback is supplied. No key is generated or persisted by this module.
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping
from uuid import uuid4

from blake3 import blake3
from gateone.verifier.pqc import MLDSA87Verifier

RECEIPT_SCHEMA = "sovereignty.gate.authorization.v1"
HASH_ALGORITHM = "BLAKE3-512"
SIGNATURE_ALGORITHM = "ML-DSA-87"
_HEX_512 = re.compile(r"^[0-9a-f]{128}$")
Signer = Callable[[bytes], bytes]


class AuthorizationReceiptError(ValueError):
    """A receipt cannot be issued or verified."""


@dataclass(frozen=True)
class GateAuthorizationReceipt:
    schema_version: str
    hash_algorithm: str
    signature_algorithm: str
    issuer: str
    audiences: tuple[str, ...]
    task_id: str
    authorization_id: str
    allowed: bool
    actor_id: str
    capability_id: str
    scopes: tuple[str, ...]
    policy_hash: str
    evidence_sequence: int | None
    issued_at: str
    expires_at: str
    digest: str
    signature_b64: str

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["audiences"] = list(self.audiences)
        value["scopes"] = list(self.scopes)
        return value


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _digest(unsigned: Mapping[str, Any]) -> str:
    return blake3(_canonical(unsigned)).hexdigest(length=64)


def issue_gate_authorization_receipt(
    decision: Any,
    *,
    task_id: str,
    actor_id: str,
    scopes: tuple[str, ...] | list[str],
    signer: Signer | None,
    audiences: tuple[str, ...] = ("sovereignty-ai-gate", "devassist420", "sovereignty-ai-studio", "git-sovereign"),
    lifetime_seconds: int = 120,
    now: datetime | None = None,
    authorization_id: str | None = None,
) -> GateAuthorizationReceipt:
    """Issue a short-lived receipt only for a real allowed Gate decision."""
    if signer is None or not callable(signer):
        raise AuthorizationReceiptError("owner-controlled ML-DSA-87 signer is required")
    if getattr(decision, "allowed", None) is not True:
        raise AuthorizationReceiptError("Gate decision is not ALLOW")
    capability_id = getattr(decision, "capability_id", None)
    policy_hash = getattr(decision, "policy_hash", None)
    evidence_sequence = getattr(decision, "evidence_sequence", None)
    if not all(isinstance(v, str) and v.strip() for v in (task_id, actor_id, capability_id, policy_hash)):
        raise AuthorizationReceiptError("task, actor, capability, and policy bindings are required")
    if not isinstance(scopes, (tuple, list)) or not scopes or not all(
        isinstance(scope, str) and scope.strip() for scope in scopes
    ):
        raise AuthorizationReceiptError("at least one explicit scope is required")
    if not audiences or not all(isinstance(a, str) and a.strip() for a in audiences):
        raise AuthorizationReceiptError("at least one explicit audience is required")
    if isinstance(lifetime_seconds, bool) or not isinstance(lifetime_seconds, int) or not 1 <= lifetime_seconds <= 300:
        raise AuthorizationReceiptError("receipt lifetime must be between 1 and 300 seconds")
    issued = now or datetime.now(timezone.utc)
    if issued.tzinfo is None or issued.utcoffset() is None:
        raise AuthorizationReceiptError("receipt issue time must be timezone-aware")
    issued = issued.astimezone(timezone.utc)
    expires = issued + timedelta(seconds=lifetime_seconds)
    unsigned = {
        "schema_version": RECEIPT_SCHEMA,
        "hash_algorithm": HASH_ALGORITHM,
        "signature_algorithm": SIGNATURE_ALGORITHM,
        "issuer": "gateone",
        "audiences": list(audiences),
        "task_id": task_id,
        "authorization_id": authorization_id or f"gate-auth-{uuid4()}",
        "allowed": True,
        "actor_id": actor_id,
        "capability_id": capability_id,
        "scopes": sorted(set(scopes)),
        "policy_hash": policy_hash,
        "evidence_sequence": evidence_sequence,
        "issued_at": issued.isoformat(),
        "expires_at": expires.isoformat(),
    }
    digest = _digest(unsigned)
    signature = signer(bytes.fromhex(digest))
    if not isinstance(signature, bytes) or not signature:
        raise AuthorizationReceiptError("ML-DSA-87 signer returned no signature bytes")
    receipt_fields = {
        **unsigned,
        "audiences": tuple(unsigned["audiences"]),
        "scopes": tuple(unsigned["scopes"]),
        "digest": digest,
        "signature_b64": base64.b64encode(signature).decode("ascii"),
    }
    return GateAuthorizationReceipt(**receipt_fields)


def verify_gate_authorization_receipt(
    receipt: Mapping[str, Any],
    *,
    public_key_b64: str,
    expected_task_id: str,
    expected_audience: str,
    now: datetime | None = None,
    max_clock_skew_seconds: int = 30,
) -> bool:
    """Verify receipt structure, bindings, freshness, BLAKE3 digest, and ML-DSA-87."""
    try:
        required = {
            "schema_version", "hash_algorithm", "signature_algorithm", "issuer",
            "audiences", "task_id", "authorization_id", "allowed", "actor_id",
            "capability_id", "scopes", "policy_hash", "evidence_sequence",
            "issued_at", "expires_at", "digest", "signature_b64",
        }
        if not isinstance(receipt, Mapping) or set(receipt) != required:
            return False
        if receipt["schema_version"] != RECEIPT_SCHEMA:
            return False
        if receipt["hash_algorithm"] != HASH_ALGORITHM or receipt["signature_algorithm"] != SIGNATURE_ALGORITHM:
            return False
        if receipt["issuer"] != "gateone" or receipt["allowed"] is not True:
            return False
        if receipt["task_id"] != expected_task_id or expected_audience not in receipt["audiences"]:
            return False
        if not all(isinstance(receipt[key], str) and receipt[key].strip() for key in (
            "authorization_id", "actor_id", "capability_id", "policy_hash", "issued_at", "expires_at", "signature_b64"
        )):
            return False
        if not isinstance(receipt["scopes"], list) or not receipt["scopes"] or not all(
            isinstance(scope, str) and scope.strip() for scope in receipt["scopes"]
        ):
            return False
        if not isinstance(receipt["audiences"], list) or not receipt["audiences"] or not all(
            isinstance(audience, str) and audience.strip() for audience in receipt["audiences"]
        ):
            return False
        digest = receipt["digest"]
        if not isinstance(digest, str) or not _HEX_512.fullmatch(digest):
            return False
        unsigned = {key: receipt[key] for key in required if key not in {"digest", "signature_b64"}}
        calculated = _digest(unsigned)
        if calculated != digest:
            return False
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            return False
        issued = datetime.fromisoformat(receipt["issued_at"].replace("Z", "+00:00"))
        expires = datetime.fromisoformat(receipt["expires_at"].replace("Z", "+00:00"))
        if issued.tzinfo is None or expires.tzinfo is None:
            return False
        current = current.astimezone(timezone.utc)
        if issued > current + timedelta(seconds=max_clock_skew_seconds) or expires <= current or expires <= issued:
            return False
        verified = MLDSA87Verifier().verify(
            payload=bytes.fromhex(calculated),
            signature_b64=receipt["signature_b64"],
            public_key_b64=public_key_b64,
        )
        return verified.available is True and verified.verified is True
    except (ValueError, TypeError, KeyError, OverflowError):
        return False
