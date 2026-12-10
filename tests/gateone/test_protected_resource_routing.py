"""Mandatory protected-resource routing and SCAR conformance tests."""
from contextlib import closing
from datetime import datetime, timedelta, timezone

from gateone.evidence.scar import SCARGateOneEvidenceRecorder
from gateone.verifier.attestation import AttestationEnvelope, AttestationVerification
from gateone.verifier.policy import AuthorityDecision, AuthorityOutcome
from gateone.verifier.resource_acl import (
    ACLOutcome,
    ProtectedResourceRegistry,
    ResourceCompartmentACL,
    ResourceGrantIssuer,
    ResourceRequest,
    RootVerifiedGrantResolver,
    SQLiteOwnerGrantRegistry,
)
from gateone.verifier.service import GateOneAuthority
from gateone.verifier.pqc import PQCVerification
from gateone.enclave.tpm_attestation import TPMVerification
from sovereignty_core.audit.scar import SCARLedger
from sovereignty_core.identity.root_of_trust import RootOfTrust, SoftwareTrustBackend


class VerifiedAttestation:
    def verify(self, envelope, *, expected_nonce):
        return AttestationVerification(
            canonical_payload=b"verified-test-payload",
            pqc=PQCVerification(True, True, "PQC_VERIFIED", "verified"),
            tpm=TPMVerification(True, True, "TPM_VERIFIED", "verified"),
            reason_code="ATTESTATION_VERIFIED",
            reason="verified",
        )


class AllowPolicy:
    def decide(self, verification):
        return AuthorityDecision(
            AuthorityOutcome.ALLOW, "ATTESTATION_VERIFIED", "verified"
        )


def _envelope():
    return AttestationEnvelope(
        identity_id="owner:device-1",
        nonce="nonce",
        issued_at=datetime.now(timezone.utc).isoformat(),
        payload={"identity_id": "owner:device-1", "operation": "resource.read"},
        signature_b64="c2ln",
        public_key_b64="cHVi",
        trusted_ak_hash="0" * 128,
        tpm_quote=None,
    )


def _configured_authority(tmp_path):
    root = RootOfTrust(SoftwareTrustBackend(b"\x55" * 32))
    grant_registry = SQLiteOwnerGrantRegistry(tmp_path / "grants.sqlite3")
    resource_registry = ProtectedResourceRegistry(tmp_path / "resources.sqlite3", root)
    now = datetime.now(timezone.utc)
    resource = {
        "resource_id": "memory:profile/owner",
        "audience": "service:memory",
        "compartment": "private/owner",
        "policy_version": "1.0.0",
    }
    resource_registry.register(resource)
    ResourceGrantIssuer(root, grant_registry).issue({
        "grant_id": "grant-owner-1",
        "subject": "owner:device-1",
        "audience": resource["audience"],
        "compartment": resource["compartment"],
        "resource_id": resource["resource_id"],
        "actions": ["read"],
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(hours=1)).isoformat(),
        "policy_version": resource["policy_version"],
    })
    acl = ResourceCompartmentACL(RootVerifiedGrantResolver(root, grant_registry))
    ledger = SCARLedger(identity_id="owner:device-1", root_of_trust=root)
    recorder = SCARGateOneEvidenceRecorder(ledger)
    authority = GateOneAuthority(
        attestation_verifier=VerifiedAttestation(),
        policy=AllowPolicy(),
        evidence_recorder=recorder,
        resource_acl=acl,
        protected_resources=resource_registry,
    )
    request = ResourceRequest(
        subject="owner:device-1",
        audience=resource["audience"],
        compartment=resource["compartment"],
        resource_id=resource["resource_id"],
        action="read",
        grant_id="grant-owner-1",
    )
    return authority, ledger, request


def test_protected_resource_cannot_use_legacy_path_without_request(tmp_path):
    authority, ledger, _ = _configured_authority(tmp_path)
    result = authority.verify(_envelope(), expected_nonce="nonce")
    assert result.decision.outcome is AuthorityOutcome.DENY
    assert result.acl_decision.reason_code == "RESOURCE_REQUEST_REQUIRED"
    assert result.evidence.metadata["resource_acl"]["decision"] == "deny"
    assert ledger.verify_integrity()


def test_registered_resource_requires_exact_signed_grant(tmp_path):
    authority, ledger, request = _configured_authority(tmp_path)
    result = authority.verify(
        _envelope(), expected_nonce="nonce", resource_request=request
    )
    assert result.decision.outcome is AuthorityOutcome.ALLOW
    assert result.acl_decision.outcome is ACLOutcome.ALLOW
    assert result.evidence.metadata["resource_acl"]["grant_id"] == "grant-owner-1"
    assert ledger.verify_integrity()


def test_unregistered_resource_is_denied_even_with_a_valid_grant_id(tmp_path):
    authority, _, request = _configured_authority(tmp_path)
    altered = ResourceRequest(
        subject=request.subject,
        audience=request.audience,
        compartment=request.compartment,
        resource_id="memory:not-registered",
        action=request.action,
        grant_id=request.grant_id,
    )
    result = authority.verify(
        _envelope(), expected_nonce="nonce", resource_request=altered
    )
    assert result.decision.outcome is AuthorityOutcome.DENY
    assert result.acl_decision.reason_code == "PROTECTED_RESOURCE_NOT_REGISTERED"


def test_resource_subject_must_equal_verified_attestation_identity(tmp_path):
    authority, _, request = _configured_authority(tmp_path)
    altered = ResourceRequest(
        subject="provider:forged",
        audience=request.audience,
        compartment=request.compartment,
        resource_id=request.resource_id,
        action=request.action,
        grant_id=request.grant_id,
    )
    result = authority.verify(
        _envelope(), expected_nonce="nonce", resource_request=altered
    )
    assert result.decision.outcome is AuthorityOutcome.DENY
    assert result.acl_decision.reason_code == "VERIFIED_SUBJECT_MISMATCH"


def test_protected_resource_registry_rejects_duplicate_registration(tmp_path):
    authority, _, request = _configured_authority(tmp_path)
    registry = authority._protected_resources
    from gateone.verifier.resource_acl import GrantIntegrityError
    import pytest
    with pytest.raises(GrantIntegrityError):
        registry.register({
            "resource_id": request.resource_id,
            "audience": request.audience,
            "compartment": request.compartment,
            "policy_version": "1.0.0",
        })


def test_authority_constructor_requires_acl_and_resource_registry(tmp_path):
    root = RootOfTrust(SoftwareTrustBackend(b"\x66" * 32))
    ledger = SCARLedger(identity_id="owner:device-1", root_of_trust=root)
    import pytest
    with pytest.raises(TypeError):
        GateOneAuthority(
            attestation_verifier=VerifiedAttestation(),
            policy=AllowPolicy(),
            evidence_recorder=SCARGateOneEvidenceRecorder(ledger),
        )


def test_protected_resource_registry_detects_tampering(tmp_path):
    from dataclasses import replace
    import pytest
    from gateone.verifier.resource_acl import GrantIntegrityError

    root = RootOfTrust(SoftwareTrustBackend(b"\\x77" * 32))
    registry = ProtectedResourceRegistry(tmp_path / "resources.sqlite3", root)
    envelope = registry.register({
        "resource_id": "memory:tamper",
        "audience": "service:memory",
        "compartment": "private",
        "policy_version": "1.0.0",
    })
    tampered = replace(
        envelope,
        resource=replace(envelope.resource, compartment="public"),
    )
    with closing(registry._connect()) as connection, connection:
        connection.execute(
            "UPDATE protected_resources SET record = ? WHERE resource_id = ?",
            (tampered.to_record(), "memory:tamper"),
        )
    with pytest.raises(GrantIntegrityError):
        registry.resolve("memory:tamper")


def test_scar_records_acl_allow_and_deny_with_grant_provenance(tmp_path):
    from gateone.verifier.resource_acl import GrantIntegrityError

    authority, ledger, request = _configured_authority(tmp_path)
    allowed = authority.verify(
        _envelope(), expected_nonce="nonce", resource_request=request
    )
    denied_request = ResourceRequest(
        subject=request.subject,
        audience=request.audience,
        compartment=request.compartment,
        resource_id=request.resource_id,
        action="admin",
        grant_id=request.grant_id,
    )
    denied = authority.verify(
        _envelope(), expected_nonce="nonce", resource_request=denied_request
    )
    assert allowed.evidence.metadata["resource_acl"]["decision"] == "allow"
    assert allowed.evidence.metadata["resource_acl"]["grant_id"] == request.grant_id
    assert denied.evidence.metadata["resource_acl"]["decision"] == "deny"
    assert denied.evidence.metadata["resource_acl"]["reason_code"] == "ACTION_NOT_GRANTED"
    assert ledger.verify_integrity()


def test_grant_policy_version_must_match_protected_resource(tmp_path):
    authority, _, request = _configured_authority(tmp_path)
    from gateone.verifier.resource_acl import GrantIntegrityError, ResourceGrantIssuer
    # Replace the grant fixture with a distinct, valid signed grant whose
    # policy version does not match the registered resource's policy.
    root = authority._protected_resources._root
    grant_registry = authority._resource_acl._resolver._registry
    now = datetime.now(timezone.utc)
    ResourceGrantIssuer(root, grant_registry).issue({
        "grant_id": "grant-policy-drift",
        "subject": request.subject,
        "audience": request.audience,
        "compartment": request.compartment,
        "resource_id": request.resource_id,
        "actions": ["read"],
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(hours=1)).isoformat(),
        "policy_version": "2.0.0",
    })
    altered = ResourceRequest(
        subject=request.subject,
        audience=request.audience,
        compartment=request.compartment,
        resource_id=request.resource_id,
        action="read",
        grant_id="grant-policy-drift",
    )
    result = authority.verify(
        _envelope(), expected_nonce="nonce", resource_request=altered
    )
    assert result.decision.outcome is AuthorityOutcome.DENY
    assert result.acl_decision.reason_code == "POLICY_VERSION_MISMATCH"
