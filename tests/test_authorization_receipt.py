from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

import pytest

from sia.authority_gate import AuthorizationDecision
from sia.authorization_receipt import (
    AuthorizationReceiptError,
    issue_gate_authorization_receipt,
    verify_gate_authorization_receipt,
)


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


def test_receipt_requires_real_signer_and_allowed_gate_decision():
    with pytest.raises(AuthorizationReceiptError, match="signer is required"):
        issue_gate_authorization_receipt(
            _decision(), task_id="task-1", actor_id="owner:device",
            scopes=("memory.read",), signer=None,
        )
    with pytest.raises(AuthorizationReceiptError, match="not ALLOW"):
        issue_gate_authorization_receipt(
            _decision(False), task_id="task-1", actor_id="owner:device",
            scopes=("memory.read",), signer=lambda payload: b"signature",
        )


def test_signed_gate_receipt_verifies_and_rejects_tampering_or_wrong_audience():
    oqs = pytest.importorskip("oqs", reason="ML-DSA-87 backend unavailable")
    now = datetime.now(timezone.utc)
    with oqs.Signature("ML-DSA-87") as signer:
        public_key = signer.generate_keypair()
        receipt = issue_gate_authorization_receipt(
            _decision(),
            task_id="task-1",
            actor_id="owner:device",
            scopes=("memory.read",),
            signer=signer.sign,
            now=now,
            authorization_id="auth-1",
        ).to_dict()
        public_key_b64 = base64.b64encode(public_key).decode("ascii")
        assert verify_gate_authorization_receipt(
            receipt, public_key_b64=public_key_b64,
            expected_task_id="task-1", expected_audience="devassist420", now=now,
        ) is True
        tampered = dict(receipt)
        tampered["scopes"] = ["memory.write"]
        assert verify_gate_authorization_receipt(
            tampered, public_key_b64=public_key_b64,
            expected_task_id="task-1", expected_audience="devassist420", now=now,
        ) is False
        assert verify_gate_authorization_receipt(
            receipt, public_key_b64=public_key_b64,
            expected_task_id="task-1", expected_audience="untrusted-client", now=now,
        ) is False
        assert verify_gate_authorization_receipt(
            receipt, public_key_b64=public_key_b64,
            expected_task_id="other-task", expected_audience="devassist420", now=now,
        ) is False


def test_expired_gate_receipt_is_denied():
    oqs = pytest.importorskip("oqs", reason="ML-DSA-87 backend unavailable")
    now = datetime.now(timezone.utc)
    with oqs.Signature("ML-DSA-87") as signer:
        public_key = signer.generate_keypair()
        receipt = issue_gate_authorization_receipt(
            _decision(), task_id="task-expired", actor_id="owner:device",
            scopes=("memory.read",), signer=signer.sign, now=now,
            lifetime_seconds=5,
        ).to_dict()
        assert verify_gate_authorization_receipt(
            receipt,
            public_key_b64=base64.b64encode(public_key).decode("ascii"),
            expected_task_id="task-expired",
            expected_audience="devassist420",
            now=now + timedelta(seconds=6),
        ) is False
