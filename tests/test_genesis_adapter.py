from __future__ import annotations

from blake3 import blake3
import json
from datetime import datetime, timedelta, timezone

import pytest

from sia.authority_gate import (
    AuthorizationDecision,
    CapabilityRecord,
    IdentityContext,
    OperationRequest,
)
from sia.genesis_adapter import authorize_genesis_envelope

GENESIS_SCHEMA_VERSION = "sovereignty.genesis.task-envelope.v3"


class FakeAuthority:
    def __init__(self, allowed: bool = True):
        self.allowed = allowed
        self.requests = []

    def authorize_operation(self, request):
        self.requests.append(request)
        return AuthorizationDecision(
            allowed=self.allowed,
            operation=str(request.operation),
            reason_code="AUTHORIZED" if self.allowed else "POLICY_DENIED",
            reason="test gate decision",
            capability_id="cap-test",
            policy_hash="policy-test",
        )


def _unsigned_body(body):
    return {
        key: value for key, value in body.items()
        if key not in {"digest", "signature_b64"}
    }


GENESIS_SCHEMA_VERSION = "sovereignty.genesis.task-envelope.v3"


def _unsigned_body(body):
    return {key: value for key, value in body.items() if key not in {"digest", "signature_b64"}}


def make_envelope(now: datetime) -> dict:
    body = {
        "schema_version": GENESIS_SCHEMA_VERSION,
        "hash_algorithm": "BLAKE3-512",
        "signature_algorithm": "ML-DSA-87",
        "envelope_id": "env-001",
        "ts": now.isoformat(),
        "actor": "owner:device",
        "intent": "read authorized context",
        "target": "resource:one",
        "constraints": {
            "approval_id": "gate-approval-1",
            "actor_id": "owner:device",
            "policy_epoch": 7,
            "expires_at": (now + timedelta(minutes=2)).isoformat(),
            "scope": ["memory.read"],
        },
        "parent_hash": "a" * 128,
        "approval_id": "gate-approval-1",
        "signature_b64": "test-signature",
    }
    body["digest"] = blake3(
        json.dumps(_unsigned_body(body), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest(length=64)
    return body


def make_request(*, scope=("memory.read",), target="resource:one"):
    return OperationRequest(
        operation="READ_MEMORY",
        identity=IdentityContext(identity_id="owner:device", verified=True),
        capability=CapabilityRecord(
            capability_id="cap-test",
            owner_identity="owner:device",
            scopes=frozenset(scope),
        ),
        requester_id="owner:device",
        resource_id=target,
        metadata={"genesis_intent": "read authorized context"},
    )


def run(envelope, authority=None, request=None, **overrides):
    now = datetime.now(timezone.utc)
    evidence = []
    kwargs = {
        "signature_verifier": lambda actor, digest, signature: (
            actor == "owner:device" and len(digest) == 64 and signature == "test-signature"
        ),
        "policy_epoch_verifier": lambda epoch: epoch == 7,
        "evidence_recorder": evidence.append,
        "parent_hash_verifier": lambda parent_hash: parent_hash == "a" * 128,
        "replay_guard": lambda envelope_id, digest: True,
        "approval_verifier": lambda approval_id, actor, target, intent, digest: (
            approval_id == "gate-approval-1"
            and actor == "owner:device"
            and target == "resource:one"
            and intent == "read authorized context"
            and len(digest) == 128
        ),
        "now": now,
    }
    kwargs.update(overrides)
    result = authorize_genesis_envelope(
        authority or FakeAuthority(),
        envelope,
        request or make_request(),
        **kwargs,
    )
    return result, evidence


def test_valid_genesis_v3_envelope_reaches_gate_and_binds_provenance():
    now = datetime.now(timezone.utc)
    authority = FakeAuthority()
    result, evidence = run(make_envelope(now), authority=authority)

    assert result.accepted is True
    assert result.authorization.reason_code == "AUTHORIZED"
    assert len(authority.requests) == 1
    metadata = authority.requests[0].metadata
    assert metadata["genesis_schema_version"] == GENESIS_SCHEMA_VERSION
    assert metadata["genesis_envelope_id"] == "env-001"
    assert metadata["genesis_target"] == "resource:one"
    assert metadata["genesis_policy_epoch"] == 7
    assert metadata["gate_approval_id"] == "gate-approval-1"
    assert evidence == []


def test_signature_field_is_not_part_of_unsigned_digest():
    envelope = make_envelope(datetime.now(timezone.utc))
    original_digest = envelope["digest"]
    envelope["signature_b64"] = "different-signature-bytes"
    recalculated = blake3(
        json.dumps(_unsigned_body(envelope), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest(length=64)
    assert recalculated == original_digest


def test_unsupported_schema_version_is_denied():
    envelope = make_envelope(datetime.now(timezone.utc))
    envelope["schema_version"] = "sovereignty.genesis.task-envelope.v1"
    result, evidence = run(envelope)
    assert result.accepted is False
    assert result.reason == "UNSUPPORTED_GENESIS_SCHEMA_VERSION"
    assert evidence


def test_invalid_digest_is_denied_and_recorded_before_gate():
    envelope = make_envelope(datetime.now(timezone.utc))
    envelope["intent"] = "tampered"
    authority = FakeAuthority()
    result, evidence = run(envelope, authority=authority)

    assert result.accepted is False
    assert result.reason == "GENESIS_DIGEST_MISMATCH"
    assert authority.requests == []
    assert evidence[0]["result"] == "DENY"


def test_invalid_signature_is_denied_and_recorded():
    result, evidence = run(
        make_envelope(datetime.now(timezone.utc)),
        signature_verifier=lambda actor, digest, signature: False,
    )
    assert result.accepted is False
    assert result.reason == "GENESIS_SIGNATURE_INVALID"
    assert evidence[0]["event"] == "genesis.envelope.rejected"


def test_stale_policy_epoch_is_denied():
    result, evidence = run(
        make_envelope(datetime.now(timezone.utc)),
        policy_epoch_verifier=lambda epoch: False,
    )
    assert result.accepted is False
    assert result.reason == "POLICY_EPOCH_STALE_OR_UNRECOGNIZED"
    assert evidence


def test_unverified_parent_hash_is_denied():
    result, evidence = run(
        make_envelope(datetime.now(timezone.utc)),
        parent_hash_verifier=lambda parent_hash: False,
    )
    assert result.accepted is False
    assert result.reason == "GENESIS_PARENT_NOT_FOUND_OR_INVALID"
    assert evidence


def test_replayed_envelope_is_denied():
    result, evidence = run(
        make_envelope(datetime.now(timezone.utc)),
        replay_guard=lambda envelope_id, digest: False,
    )
    assert result.accepted is False
    assert result.reason == "GENESIS_ENVELOPE_REPLAYED"
    assert evidence


def test_genesis_scope_cannot_exceed_gate_capability():
    authority = FakeAuthority()
    envelope = make_envelope(datetime.now(timezone.utc))
    envelope["constraints"]["scope"].append("memory.write")
    envelope["digest"] = blake3(
        json.dumps(_unsigned_body(envelope), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest(length=64)
    result, evidence = run(
        envelope,
        authority=authority,
        request=make_request(scope=("memory.read",)),
    )
    assert result.accepted is False
    assert result.reason == "GENESIS_SCOPE_EXCEEDS_GATE_CAPABILITY"
    assert authority.requests == []
    assert evidence


def test_gate_approval_id_must_be_verified_by_gate():
    authority = FakeAuthority()
    result, evidence = run(
        make_envelope(datetime.now(timezone.utc)),
        authority=authority,
        approval_verifier=lambda approval_id, actor, target, intent, digest: False,
    )
    assert result.accepted is False
    assert result.reason == "GATE_APPROVAL_ID_MISMATCH"
    assert authority.requests == []
    assert evidence


def test_target_mismatch_never_reaches_gate():
    authority = FakeAuthority()
    result, evidence = run(
        make_envelope(datetime.now(timezone.utc)),
        authority=authority,
        request=make_request(target="resource:other"),
    )
    assert result.accepted is False
    assert result.reason == "GATE_TARGET_MISMATCH"
    assert authority.requests == []
    assert evidence


def test_gate_denial_is_preserved_and_not_overridden():
    result, evidence = run(
        make_envelope(datetime.now(timezone.utc)),
        authority=FakeAuthority(allowed=False),
    )
    assert result.accepted is False
    assert result.authorization.reason_code == "POLICY_DENIED"
    assert evidence == []


def test_unknown_envelope_fields_are_rejected():
    envelope = make_envelope(datetime.now(timezone.utc))
    envelope["signed"] = True
    with pytest.raises(ValueError, match="strict Genesis v3 contract"):
        run(envelope)


def test_all_trust_callbacks_are_mandatory():
    envelope = make_envelope(datetime.now(timezone.utc))
    base = {
        "signature_verifier": lambda actor, digest, signature: True,
        "policy_epoch_verifier": lambda epoch: True,
        "evidence_recorder": lambda event: None,
        "parent_hash_verifier": lambda parent_hash: True,
        "replay_guard": lambda envelope_id, digest: True,
        "approval_verifier": lambda approval_id, actor, target, intent, digest: True,
    }
    for missing in ("signature_verifier", "parent_hash_verifier", "replay_guard", "approval_verifier"):
        kwargs = dict(base)
        kwargs.pop(missing)
        with pytest.raises(TypeError, match=missing):
            authorize_genesis_envelope(FakeAuthority(), envelope, make_request(), **kwargs)


def test_signature_field_is_excluded_from_v3_digest():
    envelope = make_envelope(datetime.now(timezone.utc))
    digest = envelope["digest"]
    envelope["signature_b64"] = "different-signature"
    recalculated = blake3(
        json.dumps(_unsigned_body(envelope), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest(length=64)
    assert recalculated == digest


def test_unsupported_genesis_schema_version_is_denied():
    envelope = make_envelope(datetime.now(timezone.utc))
    envelope["schema_version"] = "sovereignty.genesis.task-envelope.v1"
    result, evidence = run(envelope)
    assert result.accepted is False
    assert result.reason == "UNSUPPORTED_GENESIS_SCHEMA_VERSION"
    assert evidence
