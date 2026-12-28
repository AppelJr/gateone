"""Conformance tests for owner-rooted resource-compartment ACLs."""
from contextlib import closing
from datetime import datetime, timedelta, timezone

import pytest

from gateone.verifier.resource_acl import (
    ACLOutcome,
    GrantIntegrityError,
    ResourceCompartmentACL,
    ResourceGrantIssuer,
    ResourceRequest,
    RootVerifiedGrantResolver,
    SQLiteOwnerGrantRegistry,
)
from sovereignty_core.identity.root_of_trust import RootOfTrust, SoftwareTrustBackend


@pytest.fixture
def setup_acl(tmp_path):
    root = RootOfTrust(SoftwareTrustBackend(b"\x42" * 32))
    registry = SQLiteOwnerGrantRegistry(tmp_path / "owner" / "grants.sqlite3")
    issuer = ResourceGrantIssuer(root, registry)
    resolver = RootVerifiedGrantResolver(root, registry)
    acl = ResourceCompartmentACL(resolver)
    now = datetime.now(timezone.utc)
    proposal = {
        "grant_id": "grant-001",
        "subject": "provider:devassist420",
        "audience": "service:memory",
        "compartment": "family/private",
        "resource_id": "memory:profile/420",
        "actions": ["read", "write"],
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(hours=1)).isoformat(),
        "policy_version": "1.0.0",
    }
    issuer.issue(proposal)
    request = ResourceRequest(
        subject="provider:devassist420",
        audience="service:memory",
        compartment="family/private",
        resource_id="memory:profile/420",
        action="read",
        grant_id="grant-001",
    )
    return root, registry, issuer, acl, proposal, request, now


def test_exact_signed_grant_allows(setup_acl):
    _, _, _, acl, _, request, now = setup_acl
    decision = acl.authorize(request, now=now)
    assert decision.outcome is ACLOutcome.ALLOW
    assert decision.reason_code == "EXACT_GRANT_MATCH"


@pytest.mark.parametrize("field,value", [
    ("subject", "provider:other"),
    ("audience", "service:other"),
    ("compartment", "family/public"),
    ("resource_id", "memory:profile/other"),
])
def test_every_binding_must_match_exactly(setup_acl, field, value):
    _, _, _, acl, _, request, now = setup_acl
    altered = ResourceRequest(**{**request.__dict__, field: value})
    assert acl.authorize(altered, now=now).outcome is ACLOutcome.DENY


def test_missing_grant_denies(setup_acl):
    _, _, _, acl, _, request, now = setup_acl
    altered = ResourceRequest(**{**request.__dict__, "grant_id": "missing"})
    assert acl.authorize(altered, now=now).reason_code == "GRANT_NOT_FOUND"


def test_expired_grant_denies(setup_acl):
    _, _, _, acl, _, request, _ = setup_acl
    later = datetime.now(timezone.utc) + timedelta(hours=2)
    assert acl.authorize(request, now=later).reason_code == "GRANT_NOT_CURRENT"


def test_ungranted_action_denies(setup_acl):
    _, _, _, acl, _, request, now = setup_acl
    altered = ResourceRequest(**{**request.__dict__, "action": "admin"})
    assert acl.authorize(altered, now=now).reason_code == "ACTION_NOT_GRANTED"


@pytest.mark.parametrize("field,value", [
    ("subject", "provider:*"),
    ("audience", "*"),
    ("compartment", "family/*"),
    ("resource_id", "memory:*"),
])
def test_wildcard_grant_bindings_are_rejected(setup_acl, field, value):
    _, _, issuer, _, proposal, _, _ = setup_acl
    invalid = {**proposal, field: value, "grant_id": "wild-" + field}
    with pytest.raises(GrantIntegrityError):
        issuer.issue(invalid)


def test_excessive_lifetime_is_rejected(setup_acl):
    _, _, issuer, _, proposal, _, _ = setup_acl
    invalid = {**proposal, "grant_id": "long", "expires_at":
               (datetime.fromisoformat(proposal["issued_at"]) + timedelta(hours=4, seconds=1)).isoformat()}
    with pytest.raises(GrantIntegrityError):
        issuer.issue(invalid)


def test_tampered_registry_payload_is_rejected(setup_acl):
    _, registry, _, acl, _, request, now = setup_acl
    envelope = registry.get("grant-001")
    from dataclasses import replace
    tampered = replace(envelope, grant=replace(envelope.grant, resource_id="memory:other"))
    # Simulate storage corruption without using the issuer.
    with closing(registry._connect()) as connection, connection:
        connection.execute("UPDATE resource_grants SET record = ? WHERE grant_id = ?",
                           (tampered.to_record(), "grant-001"))
    assert acl.authorize(request, now=now).reason_code == "GRANT_UNTRUSTED"


def test_grant_id_is_immutable_in_registry(setup_acl):
    _, registry, _, _, _, _, _ = setup_acl
    envelope = registry.get("grant-001")
    with pytest.raises(GrantIntegrityError):
        registry.put(envelope)


def test_caller_cannot_supply_a_grant_body_to_acl(setup_acl):
    _, _, _, acl, _, request, now = setup_acl
    assert not hasattr(request, "grant")
    assert acl.authorize(request, now=now).outcome is ACLOutcome.ALLOW
