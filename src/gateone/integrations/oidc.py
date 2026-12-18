"""Strict OIDC access-token identity adapter for GateOne.

OIDC authenticates a principal. It does not grant GateOne capabilities, bypass
GateOne policy, establish hardware-backed identity, or satisfy ML-DSA/TPM
attestation. Authorization and cryptographic provenance remain independent.
"""
from __future__ import annotations

import base64
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from sia.authority_gate import IdentityContext, IdentityVerifier

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_KID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_PROCESS_CONTEXT_KEY = secrets.token_bytes(32)


def _context_tag(fields: Mapping[str, Any]) -> str:
    """Seal a verified principal context against accidental caller mutation.

    This process-local tag is not a user/device signature and is never SCAR
    evidence. Cryptographic issuer verification occurs before the tag is minted.
    """
    raw = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(_PROCESS_CONTEXT_KEY, raw, "sha256").hexdigest()


class OIDCVerificationError(ValueError):
    """Raised when an OIDC token cannot establish an authenticated principal."""


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not _B64URL_RE.fullmatch(value):
        raise OIDCVerificationError("JWT base64url segment is malformed")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError) as exc:
        raise OIDCVerificationError("JWT base64url segment is malformed") from exc


def _strict_json(raw: bytes) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise OIDCVerificationError(f"duplicate JSON member: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=pairs,
            parse_constant=lambda item: (_ for _ in ()).throw(
                OIDCVerificationError(f"invalid JSON constant: {item}")
            ),
        )
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise OIDCVerificationError("JWT JSON segment is invalid") from exc
    if not isinstance(value, dict):
        raise OIDCVerificationError("JWT JSON segment must be an object")
    return value


def _integer_claim(claims: Mapping[str, Any], name: str) -> int:
    value = claims.get(name)
    if isinstance(value, bool) or not isinstance(value, int):
        raise OIDCVerificationError(f"required integer claim missing or invalid: {name}")
    return value


@dataclass(frozen=True)
class OIDCPrincipal:
    """Authenticated identity plus separately retained token provenance."""

    issuer: str
    subject: str
    client_id: str
    token_id: str
    key_id: str
    algorithm: str
    scopes: frozenset[str]
    issued_at: int
    expires_at: int
    _verification_tag: str | None = field(default=None, init=False, repr=False, compare=False)

    def _tag_fields(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer, "subject": self.subject, "client_id": self.client_id,
            "token_id": self.token_id, "key_id": self.key_id, "algorithm": self.algorithm,
            "scopes": sorted(self.scopes), "issued_at": self.issued_at, "expires_at": self.expires_at,
        }

    @property
    def identity_id(self) -> str:
        return f"oidc:{self.issuer}#{self.subject}"

    def identity_context(self) -> IdentityContext:
        """Create a process-sealed identity assertion; never hardware-backed."""
        if self._verification_tag is None:
            raise OIDCVerificationError("principal was not created by successful token verification")
        return IdentityContext(
            identity_id=self.identity_id,
            device_id=None,
            verified=True,
            hardware_backed=False,
            metadata={
                "identity_source": "OIDC",
                "issuer": self.issuer,
                "subject": self.subject,
                "client_id": self.client_id,
                "scopes": sorted(self.scopes),
                "provenance": {
                    "token_id": self.token_id,
                    "key_id": self.key_id,
                    "algorithm": self.algorithm,
                    "issued_at": self.issued_at,
                    "expires_at": self.expires_at,
                },
                "_verification_tag": self._verification_tag,
            },
        )


def verify_oidc_access_token(
    token: str,
    *,
    jwks: Mapping[str, Any],
    issuer: str,
    audience: str,
    required_scope: str | None = None,
    now: int | None = None,
    clock_skew_seconds: int = 30,
) -> OIDCPrincipal:
    """Verify an ES256 access token against caller-pinned JWKS.

    The JWKS must be obtained from the configured issuer through an
    authenticated channel and pinned/configured by the deployment. This
    function performs no network fetch and never trusts a key embedded in
    the token.
    """
    if not isinstance(token, str) or len(token) > 16384:
        raise OIDCVerificationError("token missing or exceeds size limit")
    parts = token.split(".")
    if len(parts) != 3 or any(not part for part in parts):
        raise OIDCVerificationError("JWT must contain exactly three non-empty segments")
    header = _strict_json(_b64url_decode(parts[0]))
    claims = _strict_json(_b64url_decode(parts[1]))
    signature = _b64url_decode(parts[2])

    if header.get("alg") != "ES256":
        raise OIDCVerificationError("only ES256 compatibility tokens are accepted by this adapter")
    if header.get("typ") != "at+jwt":
        raise OIDCVerificationError("only OAuth access tokens with typ=at+jwt are accepted")
    if (
        header.get("crit")
        or header.get("jku")
        or header.get("x5u")
        or header.get("jwk")
        or "b64" in header
    ):
        raise OIDCVerificationError("untrusted JWT key or critical-header parameters are forbidden")
    kid = header.get("kid")
    if not isinstance(kid, str) or not _KID_RE.fullmatch(kid):
        raise OIDCVerificationError("JWT key id is missing or invalid")
    keys = jwks.get("keys") if isinstance(jwks, Mapping) else None
    if not isinstance(keys, list):
        raise OIDCVerificationError("configured JWKS has no keys array")
    matches = [key for key in keys if isinstance(key, Mapping) and key.get("kid") == kid]
    if len(matches) != 1:
        raise OIDCVerificationError("JWT key id is not uniquely present in configured JWKS")
    key = matches[0]
    if (
        (key.get("kty"), key.get("crv"), key.get("alg"), key.get("use"))
        != ("EC", "P-256", "ES256", "sig")
        or any(name in key for name in ("d", "p", "q", "dp", "dq", "qi", "oth"))
    ):
        raise OIDCVerificationError("JWKS key is not a public ES256 P-256 signing key")
    x, y = _b64url_decode(key.get("x", "")), _b64url_decode(key.get("y", ""))
    if len(x) != 32 or len(y) != 32 or len(signature) != 64:
        raise OIDCVerificationError("ES256 key or signature has an invalid length")
    try:
        public_key = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
        ).public_key()
        der_signature = encode_dss_signature(
            int.from_bytes(signature[:32], "big"),
            int.from_bytes(signature[32:], "big"),
        )
        public_key.verify(
            der_signature,
            f"{parts[0]}.{parts[1]}".encode("ascii"),
            ec.ECDSA(hashes.SHA256()),
        )
    except (ValueError, InvalidSignature) as exc:
        raise OIDCVerificationError("ES256 signature verification failed") from exc

    if claims.get("iss") != issuer:
        raise OIDCVerificationError("issuer mismatch")
    aud = claims.get("aud")
    if not (aud == audience or isinstance(aud, list) and audience in aud):
        raise OIDCVerificationError("audience mismatch")
    current = int(time.time()) if now is None else int(now)
    if clock_skew_seconds < 0 or clock_skew_seconds > 300:
        raise OIDCVerificationError("clock skew setting is outside the allowed range")
    exp, iat = _integer_claim(claims, "exp"), _integer_claim(claims, "iat")
    nbf = claims.get("nbf", iat)
    if isinstance(nbf, bool) or not isinstance(nbf, int):
        raise OIDCVerificationError("nbf claim is invalid")
    if (
        exp <= current - clock_skew_seconds
        or iat > current + clock_skew_seconds
        or nbf > current + clock_skew_seconds
    ):
        raise OIDCVerificationError("token is expired or not yet valid")
    if exp <= iat or exp - iat > 3600:
        raise OIDCVerificationError("token lifetime exceeds the accepted access-token window")
    subject, client_id, token_id = (
        claims.get("sub"),
        claims.get("client_id"),
        claims.get("jti"),
    )
    if not all(
        isinstance(value, str)
        and value
        and len(value) <= 256
        and not any(ord(char) < 0x21 for char in value)
        for value in (subject, client_id, token_id)
    ):
        raise OIDCVerificationError("sub, client_id and jti are required")
    raw_scope = claims.get("scope", "")
    if not isinstance(raw_scope, str) or len(raw_scope) > 4096:
        raise OIDCVerificationError("scope claim is invalid")
    scopes = frozenset(raw_scope.split())
    if required_scope and required_scope not in scopes:
        raise OIDCVerificationError("required OAuth scope is absent")
    principal = OIDCPrincipal(issuer, subject, client_id, token_id, kid, "ES256", scopes, iat, exp)
    object.__setattr__(principal, "_verification_tag", _context_tag(principal._tag_fields()))
    return principal


class OIDCIdentityVerifier(IdentityVerifier):
    """Validate identity provenance produced by verify_oidc_access_token.

    This verifier deliberately does not validate capabilities or policy. Those
    remain separate GateOne authorization stages.
    """

    def __init__(self, *, issuer: str) -> None:
        if not issuer:
            raise ValueError("trusted issuer is required")
        self._issuer = issuer

    def verify_identity(self, identity: IdentityContext | None) -> tuple[bool, str, str]:
        if identity is None or not identity.verified:
            return False, "OIDC_IDENTITY_MISSING", "A verified OIDC identity is required"
        metadata = identity.metadata
        if not isinstance(metadata, Mapping):
            return False, "OIDC_PROVENANCE_INVALID", "OIDC identity metadata is missing"
        if metadata.get("identity_source") != "OIDC" or metadata.get("issuer") != self._issuer:
            return False, "OIDC_ISSUER_MISMATCH", "Identity is not from the configured OIDC issuer"
        provenance = metadata.get("provenance")
        if not isinstance(provenance, Mapping) or not all(
            isinstance(provenance.get(name), expected)
            and not isinstance(provenance.get(name), bool)
            for name, expected in (
                ("token_id", str), ("key_id", str), ("algorithm", str),
                ("issued_at", int), ("expires_at", int),
            )
        ):
            return False, "OIDC_PROVENANCE_INVALID", "OIDC token provenance is incomplete"
        scopes = metadata.get("scopes")
        if not isinstance(scopes, (list, tuple)) or not all(isinstance(item, str) for item in scopes):
            return False, "OIDC_PROVENANCE_INVALID", "OIDC scope provenance is invalid"
        fields = {
            "issuer": metadata.get("issuer"),
            "subject": metadata.get("subject"),
            "client_id": metadata.get("client_id"),
            "token_id": provenance.get("token_id"),
            "key_id": provenance.get("key_id"),
            "algorithm": provenance.get("algorithm"),
            "scopes": sorted(scopes),
            "issued_at": provenance.get("issued_at"),
            "expires_at": provenance.get("expires_at"),
        }
        expected_tag = _context_tag(fields)
        tag = metadata.get("_verification_tag")
        if not isinstance(tag, str) or not hmac.compare_digest(tag, expected_tag):
            return False, "OIDC_CONTEXT_UNSEALED", "Identity context was not minted by this process after token verification"
        if fields["algorithm"] != "ES256" or fields["expires_at"] <= int(time.time()):
            return False, "OIDC_TOKEN_INVALID", "OIDC token provenance is expired or uses an unexpected algorithm"
        if identity.hardware_backed:
            return False, "OIDC_HARDWARE_CLAIM_INVALID", "OIDC assertion cannot claim hardware-backed identity"
        expected_identity = f"oidc:{self._issuer}#{fields['subject']}"
        if identity.identity_id != expected_identity:
            return False, "OIDC_SUBJECT_BINDING_INVALID", "OIDC subject is not bound to the identity identifier"
        if not isinstance(fields["client_id"], str) or not fields["client_id"]:
            return False, "OIDC_PROVENANCE_INVALID", "OIDC client provenance is missing"
        return True, "OIDC_IDENTITY_VERIFIED", "OIDC principal verified; GateOne capability and policy checks remain required"
