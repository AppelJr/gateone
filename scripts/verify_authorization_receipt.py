#!/usr/bin/env python3
"""Local, fail-closed GateOne v2 receipt verifier for federation adapters.

Input is one bounded JSON document on stdin. The ML-DSA-87 public key and
trust database path are process configuration, never caller-supplied fields.
No network transport, private key access, or key generation is performed.
"""
from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path
from typing import Any

from sia.authorization_receipt import verify_gate_authorization_receipt_claims
from sia.production_trust import ProductionTrustStore

MAX_INPUT_BYTES = 131_072
ALLOWED_AUDIENCES = frozenset({
    "sovereignty-ai-gate",
    "devassist420",
    "sovereignty-ai-studio",
    "git-sovereign",
})
REQUIRED_INPUT_FIELDS = frozenset({
    "receipt",
    "expected_task_id",
    "expected_task_digest",
    "expected_capability_id",
    "expected_audience",
})


def _emit(ok: bool, *, reason_code: str | None = None, claims: dict[str, Any] | None = None) -> int:
    payload: dict[str, Any] = {"ok": ok}
    if reason_code is not None:
        payload["reason_code"] = reason_code
    if claims is not None:
        payload["claims"] = claims
    sys.stdout.write(json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n")
    return 0 if ok else 1


def _runtime_ready(path_value: str | None) -> bool:
    if not path_value:
        return False
    root = Path(path_value).expanduser()
    if not root.is_dir():
        return False
    library_dirs = (root / "lib", root / "lib64")
    return any(
        candidate.is_file()
        for directory in library_dirs
        for pattern in ("liboqs.so", "liboqs.so.*", "liboqs.dylib", "oqs.dll")
        for candidate in directory.glob(pattern)
    )


def main() -> int:
    raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        return _emit(False, reason_code="INPUT_TOO_LARGE")
    try:
        request = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return _emit(False, reason_code="INPUT_INVALID_JSON")
    if not isinstance(request, dict) or set(request) != REQUIRED_INPUT_FIELDS:
        return _emit(False, reason_code="INPUT_SCHEMA_INVALID")

    receipt = request["receipt"]
    task_id = request["expected_task_id"]
    task_digest = request["expected_task_digest"]
    capability_id = request["expected_capability_id"]
    audience = request["expected_audience"]
    if not isinstance(receipt, dict):
        return _emit(False, reason_code="RECEIPT_INVALID")
    if not isinstance(task_id, str) or not task_id.strip():
        return _emit(False, reason_code="TASK_ID_INVALID")
    if not isinstance(task_digest, str) or len(task_digest) != 128:
        return _emit(False, reason_code="TASK_DIGEST_INVALID")
    try:
        bytes.fromhex(task_digest)
    except ValueError:
        return _emit(False, reason_code="TASK_DIGEST_INVALID")
    if not isinstance(capability_id, str) or not capability_id.strip():
        return _emit(False, reason_code="CAPABILITY_INVALID")
    if audience not in ALLOWED_AUDIENCES:
        return _emit(False, reason_code="AUDIENCE_NOT_ALLOWED")

    public_key_b64 = os.environ.get("GATEONE_MLDSA87_PUBLIC_KEY_B64", "")
    trust_db_value = os.environ.get("GATEONE_TRUST_DB_PATH", "")
    oqs_install_path = os.environ.get("OQS_INSTALL_PATH")
    if not public_key_b64 or not trust_db_value or not _runtime_ready(oqs_install_path):
        return _emit(False, reason_code="GATEONE_VERIFIER_NOT_CONFIGURED")
    try:
        public_key = base64.b64decode(public_key_b64, validate=True)
    except (TypeError, ValueError):
        return _emit(False, reason_code="GATEONE_PUBLIC_KEY_INVALID")
    if len(public_key) != 2592:
        return _emit(False, reason_code="GATEONE_PUBLIC_KEY_INVALID")

    trust_db = Path(trust_db_value).expanduser()
    if trust_db.is_symlink() or not trust_db.is_file():
        return _emit(False, reason_code="GATEONE_TRUST_STORE_UNAVAILABLE")

    claims = verify_gate_authorization_receipt_claims(
        receipt,
        public_key_b64=public_key_b64,
        expected_task_id=task_id,
        expected_task_digest=task_digest,
        expected_capability_id=capability_id,
        expected_audience=audience,
    )
    if claims is None or claims.get("signature_verified") is not True:
        return _emit(False, reason_code="GATEONE_RECEIPT_INVALID")

    try:
        trust_store = ProductionTrustStore(trust_db)
        consumed = trust_store.consume_authorization_receipt(
            authorization_id=claims["authorization_id"],
            audience=audience,
            task_id=claims["task_id"],
            task_digest=claims["task_digest"],
            expires_at=claims["expires_at_utc"],
        )
    except (OSError, ValueError, KeyError):
        return _emit(False, reason_code="GATEONE_TRUST_STORE_UNAVAILABLE")
    if not consumed:
        return _emit(False, reason_code="GATEONE_RECEIPT_REPLAY_OR_EXPIRED")

    return _emit(True, claims=claims)


if __name__ == "__main__":
    raise SystemExit(main())
