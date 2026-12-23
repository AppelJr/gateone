from pathlib import Path
import base64
import json
import time

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from gateone.integrations.oidc import (
    OIDCIdentityVerifier,
    OIDCVerificationError,
    verify_oidc_access_token,
)
from sia.authority_gate import OperationRequest, ProtectedOperation
from sia.mcp_authority import MCPAuthorityAdapter, _DenyAllCapabilityVerifier


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _signed_oidc_fixture():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_numbers = private_key.public_key().public_numbers()
    kid = "test-issuer-key"
    jwks = {
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "use": "sig",
            "kid": kid,
            "x": _b64url(public_numbers.x.to_bytes(32, "big")),
            "y": _b64url(public_numbers.y.to_bytes(32, "big")),
        }]
    }
    now = int(time.time())
    header = {"alg": "ES256", "typ": "at+jwt", "kid": kid}
    claims = {
        "iss": "https://issuer.example",
        "aud": "gateone-mcp",
        "sub": "owner-123",
        "client_id": "mcp-client",
        "jti": "token-123",
        "iat": now,
        "exp": now + 300,
        "scope": "workspace.read",
    }
    signing_input = f"{_b64url(json.dumps(header, separators=(',', ':')).encode())}.{_b64url(json.dumps(claims, separators=(',', ':')).encode())}"
    der = private_key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{signing_input}.{_b64url(signature)}", jwks


def test_mcp_rejects_and_audits_caller_constructed_identity_claims(tmp_path: Path) -> None:
    adapter = MCPAuthorityAdapter(workspace=tmp_path, mode="test")
    result = adapter.call_tool(
        "request-1",
        {
            "name": "workspace_read",
            "arguments": {"path": "README.md"},
            "identity": {"identity_id": "owner", "verified": True},
        },
    )
    assert result.is_error is True
    assert result.payload["decision"] == "NO_IDENTITY"
    assert result.payload["result"] == "denied"
    adapter.authority.verify_ledger()


def test_mcp_rejects_and_audits_caller_constructed_capability_claims(tmp_path: Path) -> None:
    adapter = MCPAuthorityAdapter(workspace=tmp_path, mode="test")
    result = adapter.call_tool(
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
    assert result.is_error is True
    assert result.payload["decision"] == "NO_IDENTITY"
    assert result.payload["result"] == "denied"
    adapter.authority.verify_ledger()


def test_mcp_missing_oidc_configuration_produces_anonymous_identity(tmp_path: Path) -> None:
    adapter = MCPAuthorityAdapter(workspace=tmp_path, mode="test")
    assert adapter._authenticate_identity("unverified.token.value") is None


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
    assert MCPAuthorityAdapter._opaque_capability_token(
        {"capability_id": "forged", "scopes": ["workspace.read"]}
    ) is None



def test_oidc_verifies_signature_and_mints_sealed_identity_context() -> None:
    token, jwks = _signed_oidc_fixture()
    principal = verify_oidc_access_token(
        token,
        jwks=jwks,
        issuer="https://issuer.example",
        audience="gateone-mcp",
        required_scope="workspace.read",
    )
    identity = principal.identity_context()
    assert identity.verified is True
    assert identity.identity_id == "oidc:https://issuer.example#owner-123"
    assert OIDCIdentityVerifier(issuer="https://issuer.example").verify_identity(identity)[0] is True


def test_oidc_rejects_tampered_signature() -> None:
    token, jwks = _signed_oidc_fixture()
    parts = token.split(".")
    altered = parts[0] + "." + parts[1] + "." + _b64url(b"\x00" * 64)
    with pytest.raises(OIDCVerificationError, match="ES256 signature verification failed"):
        verify_oidc_access_token(
            altered,
            jwks=jwks,
            issuer="https://issuer.example",
            audience="gateone-mcp",
        )



@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("workspace_list", {}),
        ("workspace_read", {"path": "README.md"}),
        ("workspace_analyze", {"path": "README.md"}),
        ("workspace_repo_status", {}),
    ],
)
def test_anonymous_workspace_operations_are_denied_and_audited(
    tmp_path: Path, tool_name: str, arguments: dict
) -> None:
    adapter = MCPAuthorityAdapter(workspace=tmp_path, mode="test")
    result = adapter.call_tool(
        f"anonymous-{tool_name}",
        {"name": tool_name, "arguments": arguments},
    )
    assert result.is_error is True
    assert result.payload["result"] == "denied"
    assert result.payload["request_id"] == f"anonymous-{tool_name}"
    assert result.payload["decision"] == "NO_IDENTITY"
    adapter.authority.verify_ledger()


def test_valid_oidc_identity_without_pqc_capability_is_denied_and_audited(tmp_path: Path) -> None:
    token, jwks = _signed_oidc_fixture()
    adapter = MCPAuthorityAdapter(
        workspace=tmp_path,
        mode="test",
        oidc_issuer="https://issuer.example",
        oidc_audience="gateone-mcp",
        oidc_jwks=jwks,
    )
    result = adapter.call_tool(
        "request-no-capability",
        {
            "name": "workspace_read",
            "arguments": {"path": "README.md"},
            "identity_token": token,
        },
    )
    assert result.is_error is True
    assert result.payload["decision"] == "PQC_CAPABILITY_VERIFIER_NOT_CONFIGURED"
    assert result.payload["result"] == "denied"
    assert token not in json.dumps(result.payload)
    adapter.authority.verify_ledger()



def test_invalid_oidc_token_is_denied_and_audited_without_token_disclosure(tmp_path: Path) -> None:
    _, jwks = _signed_oidc_fixture()
    adapter = MCPAuthorityAdapter(
        workspace=tmp_path,
        mode="test",
        oidc_issuer="https://issuer.example",
        oidc_audience="gateone-mcp",
        oidc_jwks=jwks,
    )
    token = "malformed.untrusted.token"
    result = adapter.call_tool(
        "request-invalid-oidc",
        {
            "name": "workspace_read",
            "arguments": {"path": "README.md"},
            "identity_token": token,
        },
    )
    assert result.is_error is True
    assert result.payload["decision"] == "OIDC_IDENTITY_MISSING"
    assert token not in json.dumps(result.payload)
    adapter.authority.verify_ledger()



@pytest.mark.parametrize(
    ("params", "expected_reason"),
    [
        (None, "invalid_params_object"),
        ({"name": "not-a-tool", "arguments": {}}, "unknown_tool"),
        ({"name": "workspace_read", "arguments": {"path": "x", "extra": "secret"}}, "unsupported_tool_arguments"),
    ],
)
def test_malformed_mcp_requests_are_denied_and_audited(
    tmp_path: Path, params: object, expected_reason: str
) -> None:
    adapter = MCPAuthorityAdapter(workspace=tmp_path, mode="test")
    result = adapter.call_tool("malformed-request", params)
    assert result.is_error is True
    assert result.payload["decision"] == "MCP_REQUEST_INVALID"
    assert result.payload["failure_reason"] == expected_reason
    adapter.authority.verify_ledger()
