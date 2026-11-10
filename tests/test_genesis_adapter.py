from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest

from sia.authority_gate import AuthorizationDecision, IdentityContext, OperationRequest
from sia.genesis_adapter import authorize_genesis_envelope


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


def make_envelope(now: datetime) -> dict:
    body = {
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
            "scope": ["context.read"],
        },
        "parent_hash": "a" * 64,
        "approval_id": "gate-approval-1",
        "signature_b64": "test-signature",
    }
    body["digest"] = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    return body


def make_request():
    return OperationRequest(
        operation="READ_MEMORY",
        identity=IdentityContext(identity_id="owner:device", verified=True),
        requester_id="owner:device",
        resource_id="resource:one",
        metadata={"genesis_intent": "read authorized context"},
    )


def run(envelope, authority=None, request=None, **overrides):
    now = datetime.now(timezone.utc)
    evidence = []
    kwargs = {
        "signature_verifier": lambda actor, digest, signature: (
            actor == "owner:device" and len(digest) == 32 and signature == "test-signature"
        ),
        "policy_epoch_verifier": lambda epoch: epoch == 7,
        "evidence_recorder": evidence.append,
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


def test_valid_genesis_envelope_reaches_gate_and_binds_provenance():
    now = datetime.now(timezone.utc)
    authority = FakeAuthority()
    result, evidence = run(make_envelope(now), authority=authority)

    assert result.accepted is True
    assert result.authorization.reason_code == "AUTHORIZED"
    assert len(authority.requests) == 1
    metadata = authority.requests[0].metadata
    assert metadata["genesis_envelope_id"] == "env-001"
    assert metadata["genesis_target"] == "resource:one"
    assert metadata["genesis_policy_epoch"] == 7
    assert evidence == []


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
    envelope = make_envelope(datetime.now(timezone.utc))
    result, evidence = run(
        envelope,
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


def test_target_mismatch_never_reaches_gate():
    authority = FakeAuthority()
    result, evidence = run(
        make_envelope(datetime.now(timezone.utc)),
        authority=authority,
        request=OperationRequest(
            operation="READ_MEMORY",
            identity=IdentityContext(identity_id="owner:device", verified=True),
            requester_id="owner:device",
            resource_id="resource:other",
            metadata={"genesis_intent": "read authorized context"},
        ),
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
    with pytest.raises(ValueError, match="strict Genesis contract"):
        run(envelope)


def test_missing_signature_verifier_is_not_permitted():
    envelope = make_envelope(datetime.now(timezone.utc))
    with pytest.raises(TypeError, match="signature_verifier"):
        authorize_genesis_envelope(
            FakeAuthority(), envelope, make_request(),
            policy_epoch_verifier=lambda epoch: True,
            evidence_recorder=lambda event: None,
        )
