from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sia.authority import SovereignAuthority
from sia.authority_gate import CapabilityRecord
from sia.genesis_runtime import LocalGenesisGateRuntime

SCHEMA = "sovereignty.genesis.task-envelope.v2"
ACTOR = "owner:device"


def _authority() -> SovereignAuthority:
    authority = SovereignAuthority(
        owner_id=ACTOR,
        policy={"default": "allow", "rules": []},
    )
    authority.initialize()
    return authority


def _request(authority: SovereignAuthority):
    return authority.make_operation_request(
        "READ_MEMORY",
        capability=CapabilityRecord(
            capability_id="cap-test",
            owner_identity=ACTOR,
            scopes=frozenset({"memory.read"}),
        ),
        resource_id="resource:one",
        metadata={"genesis_intent": "read authorized context"},
    )


def _signed_envelope(private_key, *, envelope_id="env-runtime-1", now=None):
    now = now or datetime.now(timezone.utc)
    body = {
        "schema_version": SCHEMA,
        "envelope_id": envelope_id,
        "ts": now.isoformat(),
        "actor": ACTOR,
        "intent": "read authorized context",
        "target": "resource:one",
        "constraints": {
            "approval_id": f"approval-{envelope_id}",
            "actor_id": ACTOR,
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


def _provision(runtime, private_key, envelope, digest):
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    runtime.trust_store.provision_actor(
        ACTOR, base64.b64encode(public_key).decode("ascii")
    )
    runtime.trust_store.provision_parent("a" * 64)
    runtime.trust_store.set_policy_epoch(7)
    runtime.trust_store.provision_approval(
        envelope["approval_id"],
        envelope["actor"],
        envelope["target"],
        envelope["intent"],
        digest,
    )


def test_real_gate_authority_and_sqlite_trust_store_authorize_then_deny_replay(tmp_path):
    authority = _authority()
    runtime = LocalGenesisGateRuntime(authority, tmp_path / "trust.sqlite3")
    private_key = Ed25519PrivateKey.generate()
    now = datetime.now(timezone.utc)
    envelope, digest = _signed_envelope(private_key, now=now)
    _provision(runtime, private_key, envelope, digest)

    first = runtime.authorize(envelope, _request(authority), now=now)
    assert first.accepted is True
    assert first.authorization is not None
    assert first.authorization.allowed is True
    assert first.authorization.reason_code == "AUTHORIZED"
    assert authority.verify_authority_evidence() is True

    replay = runtime.authorize(envelope, _request(authority), now=now)
    assert replay.accepted is False
    assert replay.reason == "GENESIS_ENVELOPE_REPLAYED"
    assert replay.authorization is None
    assert runtime.trust_store.verify_denial_chain() is True
    assert authority.verify_authority_evidence() is True


def test_real_gate_runtime_rejects_signature_tampering_before_authority(tmp_path):
    authority = _authority()
    runtime = LocalGenesisGateRuntime(authority, tmp_path / "trust.sqlite3")
    private_key = Ed25519PrivateKey.generate()
    now = datetime.now(timezone.utc)
    envelope, digest = _signed_envelope(
        private_key, envelope_id="env-tampered", now=now
    )
    _provision(runtime, private_key, envelope, digest)
    envelope["signature_b64"] = base64.b64encode(
        b"not-a-valid-signature"
    ).decode("ascii")

    result = runtime.authorize(envelope, _request(authority), now=now)
    assert result.accepted is False
    assert result.reason == "GENESIS_SIGNATURE_INVALID"
    assert result.authorization is None
    assert runtime.trust_store.verify_denial_chain() is True
    assert authority.verify_authority_evidence() is True
