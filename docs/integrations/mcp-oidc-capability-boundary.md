# MCP OIDC identity and capability boundary

The stdio MCP server accepts protected workspace requests only after the authority
gate verifies identity, capability, and policy. It does not fetch issuer keys
over the network.

## OIDC verifier configuration

Set all three variables together before starting `mcp_server.py`:

- `SG_MCP_OIDC_ISSUER`: exact trusted issuer identifier.
- `SG_MCP_OIDC_AUDIENCE`: exact MCP resource audience.
- `SG_MCP_OIDC_JWKS_FILE`: path to the locally pinned public JWKS JSON file.

The JWKS file must be a regular non-symlink file, no larger than 64 KiB, and
not group- or world-writable. Partial configuration aborts startup. If all
three variables are absent, OIDC is not configured and protected requests
fail closed.

The adapter verifies ES256 access tokens with `typ=at+jwt`, issuer, audience,
expiry, key identifier, and the configured pinned public key. The access token
is supplied as the top-level `identity_token` request-context field, not as a
workspace tool argument. It is used in memory only and is excluded from SCAR
and MCP audit payloads. Never put it in a tool argument, file, repository,
or log.

## Capability authorization

The top-level `capability_token` and optional `parent_capability_token`
fields accept opaque strings only. Caller-supplied identity/capability claim
objects are rejected and converted to audited denials.

A deployment must inject a trusted `CapabilityVerifier` that independently
validates the signed capability envelope against pinned public keys, including
ML-DSA-87 (FIPS 204) primary verification and the required Ed25519 companion
verification. OIDC ES256 proves identity only; it does not authorize an
operation.

No production PQC capability-envelope verifier is configured by default. The
default MCP verifier records a denial with
`PQC_CAPABILITY_VERIFIER_NOT_CONFIGURED`. It never falls back to unsigned
claims, ES256, HMAC, or a software-generated allow decision.

## Audit and failure behavior

Anonymous, malformed, invalid-token, caller-asserted, and missing-capability
requests are denied before workspace execution. The authorization decision is
written to the authority evidence ledger and the MCP audit ledger. If either
required evidence write fails, execution does not proceed.

Audit payloads include request ID, identity ID when verified, capability ID
when independently verified, operation, policy hash, decision, result, and
reason. Tokens, private keys, and workspace file contents are not audit fields.
