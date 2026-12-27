"""
Authority boundary conformance tests.

Tests that authority boundaries enforce isolation between models
and that the no-conversion rule is enforced.
"""
import pytest
from sia import SovereignAuthority
from sia.errors import codes
from sia.errors.exceptions import SIAError, RegistryNotFoundError


@pytest.fixture
def sa():
    authority = SovereignAuthority(owner_id="user:alice")
    authority.initialize()
    return authority


def test_boundary_not_found_raises(sa):
    with pytest.raises(RegistryNotFoundError):
        sa.registry.get("nonexistent")


def test_boundary_scope_stored(sa):
    sa.register_boundary("b-scope", "model:m", "creator", scope=["a", "b"])
    record = sa.registry.get("b-scope")
    assert "a" in record.scope
    assert "b" in record.scope


def test_boundary_scope_update(sa):
    sa.register_boundary("b-upd", "model:m", "creator", scope=["a"])
    sa.registry.update_scope("b-upd", ["a", "b", "c"])
    record = sa.registry.get("b-upd")
    assert record.scope == ["a", "b", "c"]


def test_boundary_no_conversion(sa):
    sa.register_boundary("b-conv", "model:m", "creator", scope=[])
    with pytest.raises(SIAError) as exc_info:
        sa.registry.assert_no_conversion("b-conv", "transformer")
    assert exc_info.value.code == codes.E_REGISTRY_CONVERSION_DENIED


def test_boundary_creator_locked(sa):
    sa.register_boundary("b-lock", "model:m", "creator", scope=[])
    from sia.errors.exceptions import CreatorLockedError
    with pytest.raises(CreatorLockedError):
        sa.registry.assert_creator_locked("b-lock", "user:mallory")


def test_boundary_list_for_model(sa):
    sa.register_boundary("b-m1a", "model:target", "creator", scope=[])
    sa.register_boundary("b-m1b", "model:target", "reader", scope=[])
    sa.register_boundary("b-m2", "model:other", "creator", scope=[])
    result = sa.registry.list_for_model("model:target")
    assert len(result) == 2
    assert all(r.model_id == "model:target" for r in result)


def test_production_rejects_software_backed_identity(monkeypatch):
    from sia.authority_adapters import IdentityAdapter

    monkeypatch.setenv("SOVEREIGNTY_ENV", "production")
    adapter = IdentityAdapter.create("user:production")
    verified, code, _ = adapter.verify_identity(adapter.identity_context())
    assert verified is False
    assert code == "HARDWARE_BACKED_IDENTITY_REQUIRED"


def test_production_requires_persistent_scar_and_hardware_root(monkeypatch, tmp_path):
    monkeypatch.setenv("SOVEREIGNTY_ENV", "production")
    with pytest.raises(RuntimeError, match="PERSISTENT_SCAR_PATH_REQUIRED"):
        SovereignAuthority(owner_id="user:production")

    with pytest.raises(RuntimeError, match="HARDWARE_BACKED_ROOT_REQUIRED"):
        SovereignAuthority(
            owner_id="user:production",
            persistent_scar_path=str(tmp_path / "scar.jsonl"),
        )


def test_evidence_adapter_persists_signed_scar_events(tmp_path):
    from sovereignty_core.identity.root_of_trust import RootOfTrust, SoftwareTrustBackend
    from sia.authority_adapters import EvidenceLedgerAdapter
    from sia.authority_gate import OperationRequest, IdentityContext, AuthorizationDecision

    root = RootOfTrust(SoftwareTrustBackend(b"stable-test-root-secret-for-scar"))
    path = tmp_path / "persistent-scar.jsonl"
    evidence = EvidenceLedgerAdapter(
        identity_id="user:test",
        root_of_trust=root,
        storage_path=str(path),
    )
    request = OperationRequest(
        operation="CALL_PROVIDER",
        identity=IdentityContext(
            identity_id="user:test",
            device_id=root.identity.identity_id,
            verified=True,
            hardware_backed=False,
        ),
        requester_id="user:test",
        resource_id="provider:xai.grok",
        model_id="grok-test",
        provider_id="xai.grok",
    )
    decision = AuthorizationDecision(
        allowed=True,
        operation="CALL_PROVIDER",
        reason_code="AUTHORIZED",
        reason="Owner policy accepted the request",
        capability_id="capability:test",
        policy_hash="blake3-512:" + ("a" * 128),
        audit_required=True,
    )
    evidence.record_decision(request, decision)
    assert path.is_file()
    assert evidence.verify_chain() is True
    assert len(evidence.ledger.events) == 1
