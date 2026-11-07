# PR-001 — Governed MCP Entry Point

## Scope

This change hardens the five MCP entry-point artifacts without changing provider routing, dashboard code, deployment assets, or unrelated authority modules.

## Canonical ownership

- `mcp_server.py` is the sole executable JSON-RPC stdio entry point.
- `src/sia/mcp_authority.py` translates MCP tool calls into the existing GateOne authority pipeline and owns bounded workspace operations.
- `tests/test_mcp_server.py` verifies protocol behavior, authority binding, and filesystem boundaries.
- `_migration/originals/mcp_server.py` is a compatibility launcher only; it delegates to the canonical entry point and contains no second implementation.
- This document defines the contract; it does not grant authorization.

## Canonical MCP tool surface

- `sovereignty_status`
- `workspace_list`
- `workspace_read`
- `workspace_analyze`
- `workspace_repo_status`

Only workspace operations are privileged and governed. The status tool reports configuration and trust posture but does not grant authority.

## Authorization boundary

MCP request parameters may identify the requested tool and its arguments. They may not supply identity, verification booleans, capability records, parent capabilities, owner IDs, or authority claims.

The adapter accepts a server-injected `AuthorizationContextProvider`. That provider must resolve the authenticated person/device and the capability from trusted local authority state. It must return the typed `TrustedAuthorizationContext` object. A missing provider, provider exception, missing identity, missing capability, invalid identity, expired/revoked capability, or policy denial results in denial before workspace execution.

The adapter deliberately does not deserialize identity or capability objects from JSON. `verified: true` is not proof of identity. A serialized capability is not proof of issuance or signature validity.

The default process configuration does not configure a trusted context provider; therefore protected workspace calls remain denied until the deployment supplies a real provider. The current software trust backend is not hardware-backed attestation and is reported as such.

## Authorization flow

```text
MCP JSON-RPC request
       |
       v
mcp_server.py (protocol only)
       |
       v
MCPAuthorityAdapter
       |
       +---- server-injected identity + capability provider
       |
       v
OperationRequest
       |
       v
SovereignAuthority / AuthorityGate
       |
       +---- DENY ------> audit evidence; no workspace call
       |
       v
AuthorizationDecision(ALLOW)
       |
       v
WorkspaceExecutor (read-only, bounded, no shell/network)
       |
       v
AuditRecorder (operation outcome)
```

## Protocol behavior

- JSON-RPC version must be `2.0`.
- Request IDs are bounded strings or integers; booleans and other types are rejected.
- `initialize`, `ping`, `tools/list`, and `tools/call` are supported.
- Notifications do not receive responses. A notification cannot trigger a privileged `tools/call`.
- Invalid requests, invalid parameters, and unknown methods produce JSON-RPC errors.
- Stdio transport emits JSON only on stdout; startup diagnostics go to stderr.
- Startup requires an existing local `SG_MCP_WORKSPACE`; there is no implicit current-directory fallback.

## Workspace safety

- Workspace root must exist and be a directory.
- Paths must be relative, bounded, NUL-free, and confined to the configured root.
- Symbolic links and hidden paths are rejected.
- Sensitive key/certificate/token file suffixes and known credential filenames are rejected.
- File reads are regular-file-only and bounded to `MAX_FILE_BYTES`.
- Directory listing is bounded by entry and result limits and does not follow symbolic links.
- Analysis is read-only.
- No shell commands, subprocess execution, writes, or network operations are exposed.
- Repository status reads Git metadata only. It reports working-tree cleanliness as unknown; it does not fabricate a clean result.

## Evidence

The authority gate records its authorization decision. The adapter additionally records `mcp.operation` with request ID, operation, identity, capability, policy hash, decision, result, and failure reason. Audit failures must be treated as operational failures by the deployment; an audit append is not a substitute for durable signed SCAR storage.

## Verification coverage

Focused tests cover:

- protocol initialization and tool listing
- malformed JSON-RPC requests, invalid IDs, unknown methods, and notifications
- rejection of caller-supplied identity/capability claims
- missing identity and capability denial
- expired and revoked capability denial
- policy-denial evidence
- authorized read/list/analyze/repo-status paths
- traversal, symlink, hidden-file, and oversized-file rejection
- provider failure closed
- no false claim that a worktree is clean
- invalid workspace configuration

## Explicit limitations

- The default stdio process does not yet load a production owner/device authentication provider. Protected operations remain denied until a trusted provider is integrated.
- The built-in software root of trust is not hardware attestation.
- Git worktree cleanliness is not evaluated because no subprocess or shell execution is permitted in this MCP executor.
- The in-memory audit ledger is not a substitute for durable, externally anchored, signed SCAR evidence.
