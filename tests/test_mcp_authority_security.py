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
