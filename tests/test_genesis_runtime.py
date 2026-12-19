from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from blake3 import blake3

from sia.authority_gate import (
    AuthorizationDecision,
    CapabilityRecord,
    IdentityContext,
    OperationRequest,
)
from sia.genesis_runtime import LocalGenesisGateRuntime
from sia.authorization_receipt import verify_gate_authorization_receipt

SCHEMA = "sovereignty.genesis.task-envelope.v3"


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


def _signed_envelope(sign, *, envelope_id="env-runtime-1", now=None):
    now = now or datetime.now(timezone.utc)
    body = {
        "schema_version": SCHEMA,
        "hash_algorithm": "BLAKE3-512",
        "signature_algorithm": "ML-DSA-87",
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
        "parent_hash": "a" * 128,
        "approval_id": f"approval-{envelope_id}",
    }
    canonical = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    digest_bytes = blake3(canonical).digest(length=64)
    digest = digest_bytes.hex()
    body["signature_b64"] = base64.b64encode(sign(digest_bytes)).decode("ascii")
    body["digest"] = digest
    return body, digest


def test_real_local_trust_store_verifies_mldsa_signature_approval_parent_epoch_and_replay(tmp_path):
    oqs = pytest.importorskip("oqs", reason="ML-DSA-87 backend unavailable on this runner")
    authority = FakeAuthority()
    runtime = LocalGenesisGateRuntime(authority, tmp_path / "trust.sqlite3")
    runtime.trust_store.set_policy_epoch(7)

    with oqs.Signature("ML-DSA-87") as signer:
        public_key = signer.generate_keypair()
        runtime.trust_store.provision_actor(
            "owner:device", base64.b64encode(public_key).decode("ascii")
        )
        runtime.trust_store.provision_parent("a" * 128)

        now = datetime.now(timezone.utc)
        envelope, digest = _signed_envelope(signer.sign, now=now)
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
    oqs = pytest.importorskip("oqs", reason="ML-DSA-87 backend unavailable on this runner")
    authority = FakeAuthority()
    runtime = LocalGenesisGateRuntime(authority, tmp_path / "trust.sqlite3")
    runtime.trust_store.set_policy_epoch(7)

    with oqs.Signature("ML-DSA-87") as signer:
        public_key = signer.generate_keypair()
        runtime.trust_store.provision_actor(
            "owner:device", base64.b64encode(public_key).decode("ascii")
        )
        runtime.trust_store.provision_parent("a" * 128)

        now = datetime.now(timezone.utc)
        envelope, digest = _signed_envelope(
            signer.sign, envelope_id="env-tampered", now=now
        )
        runtime.trust_store.provision_approval(
            envelope["approval_id"], envelope["actor"], envelope["target"],
            envelope["intent"], digest,
        )
        envelope["signature_b64"] = base64.b64encode(
            b"not-a-valid-signature"
        ).decode("ascii")

        result = runtime.authorize(envelope, _request(), now=now)
        assert result.accepted is False
        assert result.reason == "GENESIS_SIGNATURE_INVALID"
        assert authority.requests == []
        assert runtime.trust_store.verify_denial_chain() is True


def test_authorized_genesis_v3_issues_a_verifiable_downstream_receipt(tmp_path):
    oqs = pytest.importorskip("oqs", reason="ML-DSA-87 backend unavailable on this runner")
    authority = FakeAuthority()
    runtime = LocalGenesisGateRuntime(authority, tmp_path / "receipt-trust.sqlite3")
    runtime.trust_store.set_policy_epoch(7)

    with oqs.Signature("ML-DSA-87") as signer:
        public_key = signer.generate_keypair()
        public_key_b64 = base64.b64encode(public_key).decode("ascii")
        runtime.trust_store.provision_actor("owner:device", public_key_b64)
        runtime.trust_store.provision_parent("a" * 128)
        now = datetime.now(timezone.utc)
        envelope, digest = _signed_envelope(
            signer.sign, envelope_id="env-receipt", now=now
        )
        runtime.trust_store.provision_approval(
            envelope["approval_id"], envelope["actor"], envelope["target"],
            envelope["intent"], digest,
        )

        result, receipt = runtime.authorize_and_issue_receipt(
            envelope, _request(), signer=signer.sign, now=now
        )
        assert result.accepted is True
        assert receipt is not None
        payload = receipt.to_dict()
        assert set(payload["audiences"]) == {
            "sovereignty-ai-gate",
            "devassist420",
            "sovereignty-ai-studio",
            "git-sovereign",
        }
        assert verify_gate_authorization_receipt(
            payload,
            public_key_b64=public_key_b64,
            expected_task_id=envelope["envelope_id"],
            expected_task_digest=digest,
            expected_capability_id="cap-test",
            expected_audience="devassist420",
            now=now,
        ) is True
        payload["capability_id"] = "cap-admin"
        assert verify_gate_authorization_receipt(
            payload,
            public_key_b64=public_key_b64,
            expected_task_id=envelope["envelope_id"],
            expected_task_digest=digest,
            expected_capability_id="cap-test",
            expected_audience="devassist420",
            now=now,
        ) is False
