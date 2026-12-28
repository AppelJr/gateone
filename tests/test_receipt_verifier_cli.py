from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from blake3 import blake3


SCRIPT = Path(__file__).parents[1] / "scripts" / "verify_authorization_receipt.py"
SPEC = importlib.util.spec_from_file_location("gateone_receipt_cli", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
CLI = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CLI)


def _canonical_digest(value) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return blake3(raw).hexdigest(length=64)


def _fixture():
    payload = {
        "messages": [{"role": "user", "content": "private test payload"}],
        "model_id": "company/model-a",
        "max_tokens": 128,
        "context": {"source": "test"},
    }
    constraints = {
        "scope": ["ai.inference"],
        "payload_digest": _canonical_digest(payload),
        "policy_epoch": 7,
    }
    unsigned = {
        "schema_version": "sovereignty.genesis.task-envelope.v3",
        "hash_algorithm": "BLAKE3-512",
        "signature_algorithm": "ML-DSA-87",
        "envelope_id": "genesis-task-1",
        "ts": "2026-12-21T12:00:00Z",
        "actor": "owner:device",
        "intent": "ai.inference",
        "target": "company/model-a",
        "constraints": constraints,
        "parent_hash": "b" * 128,
        "approval_id": "approval-1",
    }
    digest = _canonical_digest(unsigned)
    envelope = {
        **unsigned,
        "signature_b64": "test-signature",
        "digest": digest,
    }
    return envelope, payload, digest


def test_task_envelope_digest_and_payload_binding_pass():
    envelope, payload, digest = _fixture()
    assert CLI._verify_envelope_and_payload(
        envelope,
        payload,
        expected_task_id="genesis-task-1",
        expected_task_digest=digest,
    )


def test_task_payload_change_is_rejected():
    envelope, payload, digest = _fixture()
    changed = {**payload, "messages": [{"role": "user", "content": "different"}]}
    assert not CLI._verify_envelope_and_payload(
        envelope,
        changed,
        expected_task_id="genesis-task-1",
        expected_task_digest=digest,
    )


def test_task_envelope_digest_tampering_is_rejected():
    envelope, payload, digest = _fixture()
    tampered = {**envelope, "target": "other/model"}
    assert not CLI._verify_envelope_and_payload(
        tampered,
        payload,
        expected_task_id="genesis-task-1",
        expected_task_digest=digest,
    )
