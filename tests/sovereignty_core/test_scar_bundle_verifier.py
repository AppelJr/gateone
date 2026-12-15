"""Conformance tests for read-only SCAR bundle verification."""
from __future__ import annotations

from copy import deepcopy

import pytest

from sovereignty_core.audit.scar import SCARActor, SCARLedger
from sovereignty_core.audit.scar_verify import (
    BundleVerificationError,
    strict_json_loads,
    verify_scar_bundle,
)
from sovereignty_core.identity.root_of_trust import RootOfTrust, SoftwareTrustBackend


def _ledger():
    root = RootOfTrust(SoftwareTrustBackend(b"\x09" * 32))
    ledger = SCARLedger(identity_id="human-test", root_of_trust=root)
    ledger.append_event("OWNER_ACCEPTED", actor=SCARActor.HUMAN)
    ledger.append_event("DEVICE_CHECKPOINT", actor=SCARActor.DEVICE)
    return root, ledger


def _verify(root, bundle):
    return verify_scar_bundle(
        bundle,
        trusted_public_key_hex=root.identity.public_key,
        expected_identity_id=root.identity.identity_id,
    )


def test_valid_exported_bundle_verifies_ed25519_but_not_pqc():
    root, ledger = _ledger()
    bundle = ledger.export_audit_bundle()
    result = _verify(root, bundle)

    assert result.chain_valid is True
    assert result.event_signatures_valid is True
    assert result.merkle_valid is True
    assert result.attestation_valid is True
    assert result.signature_algorithm == "Ed25519"
    assert result.pqc_status == "UNPROVEN"
    assert result.overall_status == "UNPROVEN"


def test_rejects_wrong_pinned_identity():
    root, ledger = _ledger()
    bundle = ledger.export_audit_bundle()

    with pytest.raises(BundleVerificationError, match="identity"):
        verify_scar_bundle(
            bundle,
            trusted_public_key_hex=root.identity.public_key,
            expected_identity_id="0" * 128,
        )


def test_rejects_event_signature_tampering():
    root, ledger = _ledger()
    bundle = deepcopy(ledger.export_audit_bundle())
    bundle["entries"][0]["event_type"] = "UNAUTHORIZED"

    with pytest.raises(BundleVerificationError, match="signature"):
        _verify(root, bundle)


def test_rejects_chain_reordering():
    root, ledger = _ledger()
    bundle = deepcopy(ledger.export_audit_bundle())
    bundle["entries"].reverse()

    with pytest.raises(BundleVerificationError):
        _verify(root, bundle)


def test_rejects_merkle_attestation_tampering():
    root, ledger = _ledger()
    bundle = deepcopy(ledger.export_audit_bundle())
    bundle["attestation"]["root_hash"] = "f" * 128

    with pytest.raises(BundleVerificationError, match="attestation"):
        _verify(root, bundle)


def test_strict_json_rejects_duplicate_keys():
    with pytest.raises(BundleVerificationError, match="duplicate"):
        strict_json_loads('{"status":"ready","status":"trusted"}')


def test_strict_json_rejects_nan():
    with pytest.raises(BundleVerificationError, match="non-finite"):
        strict_json_loads('{"value":NaN}')
