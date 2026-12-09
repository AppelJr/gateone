from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sia.authority_gate import (
    AuthorizationDecision,
    CapabilityRecord,
    IdentityContext,
    OperationRequest,
)
from sia.genesis_runtime import LocalGenesisGateRuntime

SCHEMA = "sovereignty.genesis.task-envelope.v2"


class FakeAuthority:
    def __init__(self):
        self.requests = []

    def authorize_operation(self, request):
        self.requests.append(request)
        return AuthorizationDecision(
            allowed=True,
            operation=str(request.operation),
            reason_code="AUTHORIZED",
            reason="delegated to GateOne authority",
            capability_id="cap-test",
            policy_hash="policy-test",
        )


def _request():
    return OperationRequest(
        operation="READ_MEMORY",
        identity=IdentityContext(identity_id="owner:device", verified=True),
        capability=CapabilityRecord(
            capability_id="cap-test",
            owner_identity="owner:device",
            scopes=frozenset({"memory.read"}),
        ),
        requester_id="owner:device",
        resource_id="resource:one",
        metadata={"genesis_intent": "read authorized context"},
    )


def _signed_envelope(private_key, *, envelope_id="env-runtime-1", now=None):
    now = now or datetime.now(timezone.utc)
    body = {
        "schema_version": SCHEMA,
        "envelope_id": envelope_id,
        "ts": now.isoformat(),
        "actor": "owner:device",
        "intent": "read authorized context",
        "target": "resource:one",
        "constraints": {
            "approval_id": f"approval-{envelope_id}",
            "actor_id": "owner:device",
            "policy_epoch": 7,
            "expires_at": (now + timedelta(minutes=2)).isoformat(),
            "scope": ["memory.read"],
        },
        "parent_hash": "a" * 64,
        "approval_id": f"approval-{envelope_id}",
        "signature_b64": None,
    }
    unsigned = {key: value for key, value in body.items() if key != "signature_b64"}
    digest = hashlib.sha256(
        json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    signature = private_key.sign(bytes.fromhex(digest))
    body["signature_b64"] = base64.b64encode(signature).decode("ascii")
    body["digest"] = digest
    return body, digest


def test_real_local_trust_store_verifies_signature_approval_parent_epoch_and_replay(tmp_path):
    authority = FakeAuthority()
    runtime = LocalGenesisGateRuntime(authority, tmp_path / "trust.sqlite3")
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    runtime.trust_store.provision_actor(
        "owner:device", base64.b64encode(public_key).decode("ascii")
    )
    runtime.trust_store.provision_parent("a" * 64)
    runtime.trust_store.set_policy_epoch(7)

    now = datetime.now(timezone.utc)
    envelope, digest = _signed_envelope(private_key, now=now)
    runtime.trust_store.provision_approval(
        envelope["approval_id"],
        envelope["actor"],
        envelope["target"],
        envelope["intent"],
        digest,
    )

    first = runtime.authorize(envelope, _request(), now=now)
    assert first.accepted is True
    assert first.authorization.reason_code == "AUTHORIZED"
    assert len(authority.requests) == 1

    replay = runtime.authorize(envelope, _request(), now=now)
    assert replay.accepted is False
    assert replay.reason == "GENESIS_ENVELOPE_REPLAYED"
    assert len(authority.requests) == 1
    assert runtime.trust_store.verify_denial_chain() is True


def test_real_local_trust_store_rejects_signature_tampering_and_records_denial(tmp_path):
    authority = FakeAuthority()
    runtime = LocalGenesisGateRuntime(authority, tmp_path / "trust.sqlite3")
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    runtime.trust_store.provision_actor(
        "owner:device", base64.b64encode(public_key).decode("ascii")
    )
    runtime.trust_store.provision_parent("a" * 64)
    runtime.trust_store.set_policy_epoch(7)

    now = datetime.now(timezone.utc)
    envelope, digest = _signed_envelope(private_key, envelope_id="env-tampered", now=now)
    runtime.trust_store.provision_approval(
        envelope["approval_id"], envelope["actor"], envelope["target"],
        envelope["intent"], digest,
    )
    envelope["signature_b64"] = base64.b64encode(b"not-a-valid-signature").decode("ascii")

    result = runtime.authorize(envelope, _request(), now=now)
    assert result.accepted is False
    assert result.reason == "GENESIS_SIGNATURE_INVALID"
    assert authority.requests == []
    assert runtime.trust_store.verify_denial_chain() is True
