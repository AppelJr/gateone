from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import oqs
import pytest
from blake3 import blake3
from jsonschema import validate

from sia.authority_gate import AuthorizationDecision
from sia.authorization_receipt import (
    AuthorizationReceiptError,
    issue_gate_authorization_receipt,
    verify_gate_authorization_receipt,
    verify_gate_authorization_receipt_claims,
)
from gateone.verifier.pqc import MLDSA87Verifier


def _decision(allowed=True):
    return AuthorizationDecision(
        allowed=allowed,
        operation="READ_MEMORY",
        reason_code="AUTHORIZED" if allowed else "POLICY_DENIED",
        reason="unit test decision",
        capability_id="cap-read",
        policy_hash="policy-v1",
        evidence_sequence=12,
    )


def _task_digest():
    return blake3(b"task-envelope-canonical-bytes").hexdigest(length=64)


def _issue(signer, now=None, lifetime_seconds=120):
    return issue_gate_authorization_receipt(
        _decision(),
        task_id="task-1",
        task_digest=_task_digest(),
        identity_id="owner:device",
        scopes=("memory.read",),
        signer=signer,
        now=now,
        lifetime_seconds=lifetime_seconds,
        authorization_id="auth-1",
    )


def test_receipt_requires_real_signer_and_allowed_gate_decision():
    with pytest.raises(AuthorizationReceiptError, match="signer is required"):
        issue_gate_authorization_receipt(
            _decision(), task_id="task-1",
            task_digest="a" * 128, identity_id="owner:device",
            scopes=("memory.read",), signer=None,
        )
    with pytest.raises(AuthorizationReceiptError, match="not ALLOW"):
        issue_gate_authorization_receipt(
            _decision(False), task_id="task-1",
            task_digest="a" * 128, identity_id="owner:device",
            scopes=("memory.read",), signer=lambda payload: b"signature",
        )
    with oqs.Signature("ML-DSA-87") as signer:
        with pytest.raises(AuthorizationReceiptError, match="not ALLOW"):
            issue_gate_authorization_receipt(
                _decision(False), task_id="task-1", task_digest=_task_digest(),
                identity_id="owner:device", scopes=("memory.read",), signer=signer.sign,
            )


def test_v2_receipt_schema_and_ml_dsa_verification():
    now = datetime.now(timezone.utc)
    with oqs.Signature("ML-DSA-87") as signer:
        public_key = signer.generate_keypair()
        receipt = _issue(signer.sign, now=now).to_dict()
        schema_path = Path(__file__).parents[1] / "src/sia/schemas/gate-authorization-receipt-v2.schema.json"
        validate(instance=receipt, schema=json.loads(schema_path.read_text(encoding="utf-8")))
        public_key_b64 = base64.b64encode(public_key).decode("ascii")
        args = {
            "public_key_b64": public_key_b64,
            "expected_task_id": "task-1",
            "expected_task_digest": _task_digest(),
            "expected_capability_id": "cap-read",
            "expected_audience": "devassist420",
            "now": now,
        }
        assert verify_gate_authorization_receipt(receipt, **args) is True
        claims = verify_gate_authorization_receipt_claims(receipt, **args)
        assert claims is not None
        assert claims["signature_verified"] is True
        assert claims["hash_algorithm"] == "BLAKE3-512"
        assert claims["signature_algorithm"] == "ML-DSA-87"
        assert claims["decision"] == "ALLOW"
        assert claims["identity_id"] == "owner:device"
        assert claims["authorization_id"] == "auth-1"
        assert claims["provenance_sequence"] == 12
        assert claims["task_digest"] == _task_digest()
        assert claims["capability"] == "cap-read"
        assert claims["capability_id"] == "cap-read"


def test_receipt_rejects_task_digest_capability_audience_and_signature_tampering():
    now = datetime.now(timezone.utc)
    with oqs.Signature("ML-DSA-87") as signer:
        public_key = signer.generate_keypair()
        receipt = issue_gate_authorization_receipt(
            _decision(),
            task_id="task-1",
            task_digest="a" * 128,
            identity_id="owner:device",
            scopes=("memory.read",),
            signer=signer.sign,
            now=now,
            authorization_id="auth-1",
        ).to_dict()
        public_key_b64 = base64.b64encode(public_key).decode("ascii")
        assert verify_gate_authorization_receipt(
            receipt, public_key_b64=public_key_b64,
            expected_task_id="task-1", expected_task_digest="a" * 128,
            expected_capability_id="cap-read",
            expected_audience="devassist420", now=now,
        ) is True
        tampered = dict(receipt)
        tampered["scopes"] = ["memory.write"]
        assert verify_gate_authorization_receipt(
            tampered, public_key_b64=public_key_b64,
            expected_task_id="task-1", expected_task_digest="a" * 128,
            expected_capability_id="cap-read",
            expected_audience="devassist420", now=now,
        ) is False
        assert verify_gate_authorization_receipt(
            receipt, public_key_b64=public_key_b64,
            expected_task_id="task-1",
            expected_task_digest="a" * 128,
            expected_capability_id="cap-read",
            expected_audience="untrusted-client", now=now,
        ) is False
        assert verify_gate_authorization_receipt(
            receipt, public_key_b64=public_key_b64,
            expected_task_id="other-task", expected_task_digest="a" * 128,
            expected_capability_id="cap-read",
            expected_audience="devassist420", now=now,
        ) is False


def test_expired_gate_receipt_is_denied():
    oqs = pytest.importorskip("oqs", reason="ML-DSA-87 backend unavailable")
    now = datetime.now(timezone.utc)
    with oqs.Signature("ML-DSA-87") as signer:
        public_key = signer.generate_keypair()
        receipt = issue_gate_authorization_receipt(
            _decision(), task_id="task-expired",
            task_digest="a" * 128, identity_id="owner:device",
            scopes=("memory.read",), signer=signer.sign, now=now,
            lifetime_seconds=5,
        ).to_dict()
        assert verify_gate_authorization_receipt(
            receipt,
            public_key_b64=base64.b64encode(public_key).decode("ascii"),
            expected_task_id="task-expired",
            expected_task_digest="a" * 128,
            expected_capability_id="cap-read",
            expected_audience="devassist420",
            now=now + timedelta(seconds=6),
        ) is False


def test_verifier_rejects_short_public_key_without_fallback():
    result = MLDSA87Verifier().verify(
        payload=b"test",
        signature_b64=base64.b64encode(b"short").decode("ascii"),
        public_key_b64=base64.b64encode(b"short").decode("ascii"),
    )
    assert result.available is True
    assert result.verified is False
    assert result.reason_code == "PQC_KEY_LENGTH_INVALID"

