# MCP trust-provider contract

**Status: interface enforced; production providers not wired.**

## Trust boundary

MCP JSON-RPC parameters are untrusted input. The fields `identity`, `capability`, and `parent_capability` may contain opaque references only. They must never be converted directly into trusted Gate objects.

`MCPAuthorityAdapter` accepts three optional process-local callbacks:

- `identity_resolver(request_id, params) -> IdentityContext | None`
- `capability_resolver(request_id, params) -> CapabilityRecord | None`
- `parent_capability_resolver(request_id, params) -> CapabilityRecord | None`

The resolver implementation is responsible for proving the reference belongs to the current owner-authorized session and is not revoked, expired, forged, or bound to another actor/device. Capability resolution must validate issuer authority, scope, expiry, revocation, and parent lineage before returning a typed Gate record.

## Fail-closed behavior

- No identity resolver: no verified identity is available; Gate denies.
- No capability resolver: no Gate capability is available; Gate denies.
- Resolver exception: resolved object is discarded; Gate denies and the SCAR/audit payload marks `trust_resolution_failed=true`.
- Resolver returns a dictionary or another untrusted type: discarded; Gate denies.
- No raw `verified: true` boolean or caller-constructed capability is trusted.
- All privileged MCP workspace operations still pass through `SovereignAuthority.authorize_operation` and the central audit recorder.

The built-in default server has no production resolvers configured. Its workspace tools therefore remain denied. The in-memory resolver registry in `tests/test_mcp_server.py` is test-only and must not be copied into production.

## Production acceptance criteria

1. Wire an owner-authorized local identity/session provider into `SovereignMCPServer` composition.
2. Wire Gate-issued capability and parent-capability resolvers backed by the canonical revocation and issuer records.
3. Prove owner/device binding and capability integrity with adversarial tests using the actual production provider.
4. Prove missing, expired, revoked, replayed, wrong-device, wrong-owner, and insufficient-scope cases are denied and durably audited.
5. Re-audit S-001C before enabling privileged MCP tools.

Until those criteria pass, status is **BLOCKED / DENY BY DEFAULT**. This document is a technical contract, not a security certification.
