from __future__ import annotations

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_sovereignty_license_digest_and_byte_length_match_exact_artifact():
    record = json.loads((ROOT / "provenance/license-integrity.json").read_text())
    artifact = ROOT / record["artifact_path"]
    raw = artifact.read_bytes()

    assert record["digest_algorithm"] == "SHA3-512"
    assert hashlib.sha3_512(raw).hexdigest() == record["digest"]
    assert len(raw) == record["byte_length"]


def test_ownership_manifest_fails_closed_until_authority_and_third_party_review():
    manifest = json.loads((ROOT / "provenance/ownership-manifest.json").read_text())

    assert manifest["ownership"]["authority_verified"] is False
    assert manifest["ownership"]["licensor"] is None
    assert manifest["covered_materials"] == []
    assert manifest["third_party_inventory"]["status"] == "NOT_AUDITED"
    assert manifest["commercial_authorization"]["enabled"] is False
