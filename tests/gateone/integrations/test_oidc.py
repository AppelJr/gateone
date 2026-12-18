from __future__ import annotations

import base64
import json
import time
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from gateone.integrations.oidc import (
    OIDCIdentityVerifier,
    OIDCVerificationError,
    verify_oidc_access_token,
)


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def make_token(*, issuer="https://auth.example.test", audience="gateone-api", now=None):
    now = int(time.time()) if now is None else now
    private = ec.generate_private_key(ec.SECP256R1())
    numbers = private.public_key().public_numbers()
    jwk = {
        "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "auth-key-1",
        "x": b64u(numbers.x.to_bytes(32, "big")), "y": b64u(numbers.y.to_bytes(32, "big")),
    }
    header = {"alg": "ES256", "typ": "at+jwt", "kid": "auth-key-1"}
    claims = {
        "iss": issuer, "sub": "owner-123", "aud": audience, "client_id": "gateone-client",
        "jti": "token-123", "scope": "openid gateone.invoke", "iat": now, "nbf": now, "exp": now + 600,
    }
    encoded = (
        f"{b64u(json.dumps(header, separators=(',', ':')).encode())}."
        f"{b64u(json.dumps(claims, separators=(',', ':')).encode())}"
    )
    der = private.sign(encoded.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{encoded}.{b64u(raw)}", {"keys": [jwk]}


def test_valid_oidc_identity_is_not_hardware_backed_or_authorized():
    token, jwks = make_token()
    principal = verify_oidc_access_token(
        token, jwks=jwks, issuer="https://auth.example.test", audience="gateone-api",
        required_scope="gateone.invoke",
    )
    context = principal.identity_context()
    assert context.verified is True
    assert context.hardware_backed is False
    assert context.device_id is None
    assert OIDCIdentityVerifier(issuer="https://auth.example.test").verify_identity(context)[0]
    assert context.metadata["provenance"]["token_id"] == "token-123"


def test_scope_is_not_granted_by_missing_claim():
    token, jwks = make_token()
    with pytest.raises(OIDCVerificationError, match="scope"):
        verify_oidc_access_token(
            token, jwks=jwks, issuer="https://auth.example.test",
            audience="gateone-api", required_scope="admin",
        )


def test_wrong_audience_fails_closed():
    token, jwks = make_token()
    with pytest.raises(OIDCVerificationError, match="audience"):
        verify_oidc_access_token(
            token, jwks=jwks, issuer="https://auth.example.test", audience="other-api"
        )


def test_expired_token_fails_closed():
    now = 1_900_000_000
    token, jwks = make_token(now=now - 700)
    with pytest.raises(OIDCVerificationError, match="expired"):
        verify_oidc_access_token(
            token, jwks=jwks, issuer="https://auth.example.test",
            audience="gateone-api", now=now,
        )


def test_unknown_or_duplicate_kid_fails_closed():
    token, jwks = make_token()
    jwks["keys"].append(dict(jwks["keys"][0]))
    with pytest.raises(OIDCVerificationError, match="uniquely"):
        verify_oidc_access_token(
            token, jwks=jwks, issuer="https://auth.example.test", audience="gateone-api"
        )


def test_modified_signature_fails_closed():
    token, jwks = make_token()
    parts = token.split(".")
    signature = bytearray(
        base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
    )
    signature[-1] ^= 1
    token = ".".join(parts[:2] + [b64u(bytes(signature))])
    with pytest.raises(OIDCVerificationError, match="signature"):
        verify_oidc_access_token(
            token, jwks=jwks, issuer="https://auth.example.test", audience="gateone-api"
        )


def test_oidc_verifier_rejects_hardware_backed_claim():
    token, jwks = make_token()
    principal = verify_oidc_access_token(
        token, jwks=jwks, issuer="https://auth.example.test", audience="gateone-api"
    )
    forged = replace(principal.identity_context(), hardware_backed=True)
    assert not OIDCIdentityVerifier(issuer="https://auth.example.test").verify_identity(forged)[0]


def test_id_token_type_is_not_accepted_as_access_token():
    token, jwks = make_token()
    parts = token.split(".")
    header = json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))
    header["typ"] = "JWT"
    encoded_header = b64u(json.dumps(header, separators=(",", ":")).encode())
    # Changing the protected header invalidates its signature as well; type rejection occurs first.
    token = ".".join([encoded_header, parts[1], parts[2]])
    with pytest.raises(OIDCVerificationError, match="typ=at\\+jwt"):
        verify_oidc_access_token(
            token, jwks=jwks, issuer="https://auth.example.test", audience="gateone-api"
        )


def test_caller_constructed_principal_cannot_mint_verified_identity():
    from gateone.integrations.oidc import OIDCPrincipal
    forged = OIDCPrincipal(
        "https://auth.example.test", "owner-123", "gateone-client", "token-123",
        "auth-key-1", "ES256", frozenset({"gateone.invoke"}), 100, 200,
    )
    with pytest.raises(OIDCVerificationError, match="not created"):
        forged.identity_context()


def test_mutated_oidc_context_fails_process_seal():
    from dataclasses import replace
    token, jwks = make_token()
    principal = verify_oidc_access_token(
        token, jwks=jwks, issuer="https://auth.example.test", audience="gateone-api"
    )
    context = principal.identity_context()
    changed = dict(context.metadata)
    changed["subject"] = "attacker"
    forged = replace(context, metadata=changed)
    allowed, code, _ = OIDCIdentityVerifier(issuer="https://auth.example.test").verify_identity(forged)
    assert not allowed and code == "OIDC_CONTEXT_UNSEALED"
