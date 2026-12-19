from pathlib import Path

import pytest

from sia.authority_gate import OperationRequest, ProtectedOperation
from sia.mcp_authority import MCPAuthorityAdapter, _DenyAllCapabilityVerifier


def test_mcp_rejects_caller_constructed_identity_claims(tmp_path: Path) -> None:
    adapter = MCPAuthorityAdapter(workspace=tmp_path, mode="test")
    with pytest.raises(ValueError, match="Caller-constructed identity/capability claims are forbidden"):
        adapter.call_tool(
            "request-1",
            {
                "name": "workspace_read",
                "arguments": {"path": "README.md"},
                "identity": {"identity_id": "owner", "verified": True},
            },
        )


def test_mcp_rejects_caller_constructed_capability_claims(tmp_path: Path) -> None:
    adapter = MCPAuthorityAdapter(workspace=tmp_path, mode="test")
    with pytest.raises(ValueError, match="Caller-constructed identity/capability claims are forbidden"):
        adapter.call_tool(
            "request-2",
            {
                "name": "workspace_read",
                "arguments": {"path": "README.md"},
                "capability": {
                    "capability_id": "forged",
                    "owner_identity": "owner",
                    "scopes": ["workspace.read"],
                },
            },
        )


def test_mcp_requires_configured_oidc_before_accepting_identity_token(tmp_path: Path) -> None:
    adapter = MCPAuthorityAdapter(workspace=tmp_path, mode="test")
    with pytest.raises(ValueError, match="OIDC issuer, audience and pinned JWKS are required"):
        adapter._authenticate_identity("unverified.token.value")


def test_mcp_default_capability_verifier_fails_closed() -> None:
    verifier = _DenyAllCapabilityVerifier()
    request = OperationRequest(
        operation=ProtectedOperation.WORKSPACE_READ,
        identity=None,
        capability="opaque-capability-token",
    )
    decision = verifier.verify_capability(request)
    assert decision.allowed is False
    assert decision.reason_code == "PQC_CAPABILITY_VERIFIER_NOT_CONFIGURED"
    assert "ML-DSA-87" in decision.reason
    assert "Ed25519" in decision.reason


def test_mcp_capability_input_must_be_opaque_string() -> None:
    with pytest.raises(ValueError, match="capability token must be a non-empty opaque string"):
        MCPAuthorityAdapter._opaque_capability_token(
            {"capability_id": "forged", "scopes": ["workspace.read"]}
        )
