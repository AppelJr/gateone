from __future__ import annotations

import base64
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

GENESIS_ROOT = Path(__file__).resolve().parents[1] / "third_party" / "provenance" / "genesis"
if not (GENESIS_ROOT / "task_envelope.py").is_file():
    raise RuntimeError("Genesis provenance submodule is required for cross-repository contract tests")
sys.path.insert(0, str(GENESIS_ROOT))

from task_envelope import TaskEnvelope  # noqa: E402
from sia.authority_gate import (  # noqa: E402
    AuthorizationDecision,
    CapabilityRecord,
    IdentityContext,
    OperationRequest,
)
from sia.genesis_runtime import LocalGenesisGateRuntime  # noqa: E402


class RecordingAuthority:
    def __init__(self):
        self.requests = []

    def authorize_operation(self, request):
        self.requests.append(request)
        return AuthorizationDecision(
            allowed=True,
            operation=str(request.operation),
            reason_code="AUTHORIZED",
            reason="delegated to GateOne authority",
            capability_id="cap-cross-repo",
            policy_hash="policy-cross-repo",
        )


def _request():
    return OperationRequest(
        operation="READ_MEMORY",
        identity=IdentityContext(identity_id="owner:device", verified=True),
        capability=CapabilityRecord(
            capability_id="cap-cross-repo",
            owner_identity="owner:device",
            scopes=frozenset({"memory.read"}),
        ),
        requester_id="owner:device",
        resource_id="resource:one",
        metadata={"genesis_intent": "read authorized context"},
    )


def test_genesis_submodule_v2_envelope_is_verified_by_gateone_runtime(tmp_path):
    now = datetime.now(timezone.utc)
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    approval_id = "gate-approval-cross-repo"
    parent_hash = "a" * 64

    genesis = TaskEnvelope(
        envelope_id="genesis-cross-repo-001",
        ts=now.isoformat(),
        actor="owner:device",
        intent="read authorized context",
        target="resource:one",
        constraints={
            "approval_id": approval_id,
            "actor_id": "owner:device",
            "policy_epoch": 7,
            "expires_at": (now + timedelta(minutes=2)).isoformat(),
            "scope": ["memory.read"],
        },
        parent_hash=parent_hash,
        approval_id=approval_id,
    )
    envelope = genesis.signed(private_key.sign).to_dict()

    authority = RecordingAuthority()
    runtime = LocalGenesisGateRuntime(authority, tmp_path / "genesis-gate.sqlite3")
    runtime.trust_store.provision_actor(
        "owner:device", base64.b64encode(public_key).decode("ascii")
    )
    runtime.trust_store.provision_parent(parent_hash)
    runtime.trust_store.set_policy_epoch(7)
    runtime.trust_store.provision_approval(
        approval_id,
        "owner:device",
        "resource:one",
        "read authorized context",
        envelope["digest"],
    )

    result = runtime.authorize(envelope, _request(), now=now)
    assert envelope["schema_version"] == "sovereignty.genesis.task-envelope.v2"
    assert result.accepted is True
    assert result.authorization.reason_code == "AUTHORIZED"
    assert len(authority.requests) == 1
    assert authority.requests[0].metadata["genesis_envelope_digest"] == envelope["digest"]
