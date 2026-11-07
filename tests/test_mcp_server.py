from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from mcp_server import PROTOCOL_VERSION, SovereignMCPServer
from sia import ProtectedOperation, SovereignAuthority
from sia.authority_gate import CapabilityRecord
from sia.mcp_authority import (
    MAX_FILE_BYTES,
    MCPAuthorityAdapter,
    TrustedAuthorizationContext,
    WorkspaceExecutor,
)


def call_tool(
    server: SovereignMCPServer,
    name: str,
    arguments: dict | None = None,
    **extra_params: object,
) -> dict:
    response = server.handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}, **extra_params},
        }
    )
    assert response is not None
    return response


def tool_payload(
    server: SovereignMCPServer,
    name: str,
    arguments: dict | None = None,
    **extra_params: object,
) -> dict:
    response = call_tool(server, name, arguments, **extra_params)
    return json.loads(response["result"]["content"][0]["text"])


def allow_policy(*operations: ProtectedOperation) -> dict:
    return {
        "default": "deny",
        "rules": [
            {
                "id": f"allow-{operation.value.lower()}",
                "effect": "allow",
                "match": {"operation": operation.value},
            }
            for operation in operations
        ],
    }


def make_server(
    workspace: Path,
    *,
    policy: dict | None = None,
    workspace_executor: WorkspaceExecutor | None = None,
    context_factory=None,
) -> tuple[SovereignMCPServer, SovereignAuthority]:
    authority = SovereignAuthority(
        owner_id="user:alice",
        policy=policy or {"default": "deny", "rules": []},
    )
    authority.initialize()

    def context_provider(_operation, _resource):
        if context_factory is None:
            return TrustedAuthorizationContext(identity=None, capability=None)
        return context_factory(authority)

    adapter = MCPAuthorityAdapter(
        workspace=workspace,
        mode="offline",
        authority=authority,
        workspace_executor=workspace_executor,
        authorization_context_provider=context_provider,
    )
    return SovereignMCPServer(
        workspace=workspace,
        mode="offline",
        authority_adapter=adapter,
    ), authority


def trusted_context(
    authority: SovereignAuthority,
    *,
    scopes: list[str] | None = None,
    expires_at: str | int | None = None,
    revoked: bool = False,
) -> TrustedAuthorizationContext:
    identity = authority.identity_context()
    capability = None
    if scopes is not None:
        capability = CapabilityRecord(
            capability_id="test-capability",
            owner_identity=authority.owner_id,
            scopes=frozenset(scopes),
            issuer_device=identity.device_id,
            expires_at=(
                expires_at
                if expires_at is not None
                else int((datetime.now(timezone.utc) + timedelta(minutes=5)).timestamp())
            ),
            revoked=revoked,
        )
    return TrustedAuthorizationContext(identity=identity, capability=capability)


def last_mcp_event(authority: SovereignAuthority):
    event = authority.ledger.tail(1)[0]
    assert event.event_type == "mcp.operation"
    return event


class SpyExecutor(WorkspaceExecutor):
    def __init__(self, workspace: Path) -> None:
        super().__init__(workspace)
        self.called = False

    def execute(self, tool_name: str, arguments: dict[str, object]) -> dict[str, object]:
        self.called = True
        return super().execute(tool_name, arguments)


def test_status_initialize_and_tool_surface_are_local_first(tmp_path: Path) -> None:
    server, _authority = make_server(tmp_path)

    response = server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"})

    assert response is not None
    assert response["result"]["protocolVersion"] == PROTOCOL_VERSION
    assert tool_payload(server, "sovereignty_status")["network"] == "disabled by this MCP server"
    listed = server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert listed is not None
    assert [tool["name"] for tool in listed["result"]["tools"]] == [
        "sovereignty_status",
        "workspace_list",
        "workspace_read",
        "workspace_analyze",
        "workspace_repo_status",
    ]


def test_json_rpc_rejects_invalid_requests_and_unknown_methods(tmp_path: Path) -> None:
    server, _authority = make_server(tmp_path)
    assert server.handle({"jsonrpc": "1.0", "id": 1, "method": "ping"})["error"]["code"] == -32600
    assert server.handle({"jsonrpc": "2.0", "id": True, "method": "ping"})["error"]["code"] == -32600
    assert server.handle({"jsonrpc": "2.0", "id": 2, "method": "missing"})["error"]["code"] == -32601
    assert server.handle({"jsonrpc": "2.0", "method": "tools/call", "params": {}}) is None
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_caller_cannot_supply_identity_or_capability_authority(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("local data", encoding="utf-8")
    spy = SpyExecutor(tmp_path)
    server, _authority = make_server(tmp_path, workspace_executor=spy)

    response = call_tool(
        server,
        "workspace_read",
        {"path": "notes.txt"},
        identity={"identity_id": "user:alice", "verified": True},
        capability={
            "capability_id": "forged",
            "owner_identity": "user:alice",
            "scopes": ["workspace.read"],
        },
    )

    assert response["result"]["isError"] is True
    assert spy.called is False


def test_workspace_tools_deny_without_server_resolved_identity_and_capability(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("local data", encoding="utf-8")
    spy = SpyExecutor(tmp_path)
    server, authority = make_server(tmp_path, workspace_executor=spy)

    denied = tool_payload(server, "workspace_read", {"path": "notes.txt"})

    assert denied["decision"] == "NO_IDENTITY"
    assert denied["result"] == "denied"
    assert spy.called is False
    assert last_mcp_event(authority).payload["result"] == "denied"


def test_workspace_tools_deny_missing_expired_and_revoked_capabilities(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("local data", encoding="utf-8")
    authority = SovereignAuthority(owner_id="user:alice")
    authority.initialize()
    identity = authority.identity_context()

    missing_server, _ = make_server(
        tmp_path,
        context_factory=lambda current: TrustedAuthorizationContext(
            identity=current.identity_context(), capability=None
        ),
    )
    missing = tool_payload(missing_server, "workspace_read", {"path": "notes.txt"})
    assert missing["decision"] == "MISSING_CAPABILITY"

    expired_context = trusted_context(
        authority,
        scopes=["workspace.read"],
        expires_at=int((datetime.now(timezone.utc) - timedelta(seconds=1)).timestamp()),
    )
    expired_server, _ = make_server(tmp_path, trusted_context=expired_context)
    expired = tool_payload(expired_server, "workspace_read", {"path": "notes.txt"})
    assert expired["decision"] == "EXPIRED_CAPABILITY"

    revoked_server, _ = make_server(
        tmp_path,
        context_factory=lambda current: trusted_context(
            current, scopes=["workspace.read"], revoked=True
        ),
    )
    revoked = tool_payload(revoked_server, "workspace_read", {"path": "notes.txt"})
    assert revoked["decision"] == "EXPIRED_CAPABILITY"


def test_workspace_policy_denial_is_recorded(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("local data", encoding="utf-8")
    authority = SovereignAuthority(owner_id="user:alice")
    authority.initialize()
    server, authority = make_server(
        tmp_path,
        context_factory=lambda current: trusted_context(current, scopes=["workspace.read"]),
    )

    denial = tool_payload(server, "workspace_read", {"path": "notes.txt"})

    event = last_mcp_event(authority)
    assert denial["decision"] == "POLICY_DENIED"
    assert event.payload["request_id"] == 1
    assert event.payload["operation"] == ProtectedOperation.WORKSPACE_READ.value
    assert event.payload["identity_id"] == authority.owner_id
    assert event.payload["result"] == "denied"
    assert event.timestamp


def test_workspace_read_succeeds_only_after_authorization_and_records_evidence(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("local data", encoding="utf-8")
    authority = SovereignAuthority(
        owner_id="user:alice",
        policy=allow_policy(ProtectedOperation.WORKSPACE_READ),
    )
    authority.initialize()
    server, authority = make_server(
        tmp_path,
        policy=allow_policy(ProtectedOperation.WORKSPACE_READ),
        context_factory=lambda current: trusted_context(current, scopes=["workspace.read"]),
    )

    result = tool_payload(server, "workspace_read", {"path": "notes.txt"})

    event = last_mcp_event(authority)
    assert result == {"path": "notes.txt", "content": "local data"}
    assert event.payload["decision"] == "AUTHORIZED"
    assert event.payload["result"] == "success"


def test_workspace_list_is_governed_and_filters_sensitive_files(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("local data", encoding="utf-8")
    (tmp_path / ".env").write_text("TOKEN=private", encoding="utf-8")
    (tmp_path / "private.pem").write_text("private", encoding="utf-8")
    authority = SovereignAuthority(
        owner_id="user:alice",
        policy=allow_policy(ProtectedOperation.WORKSPACE_LIST),
    )
    authority.initialize()
    server, authority = make_server(
        tmp_path,
        policy=allow_policy(ProtectedOperation.WORKSPACE_LIST),
        context_factory=lambda current: trusted_context(current, scopes=["workspace.list"]),
    )

    result = tool_payload(server, "workspace_list")

    assert result["files"] == ["notes.txt"]
    assert last_mcp_event(authority).payload["result"] == "success"


def test_workspace_read_rejects_traversal_symlinks_hidden_and_oversized_files(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("local data", encoding="utf-8")
    (tmp_path / ".env").write_text("TOKEN=private", encoding="utf-8")
    (tmp_path / "huge.txt").write_text("x" * (MAX_FILE_BYTES + 1), encoding="utf-8")
    outside = tmp_path.parent / f"{tmp_path.name}-outside.txt"
    outside.write_text("outside", encoding="utf-8")
    (tmp_path / "escape.txt").symlink_to(outside)
    authority = SovereignAuthority(
        owner_id="user:alice",
        policy=allow_policy(ProtectedOperation.WORKSPACE_READ),
    )
    authority.initialize()
    server, _ = make_server(
        tmp_path,
        policy=allow_policy(ProtectedOperation.WORKSPACE_READ),
        context_factory=lambda current: trusted_context(current, scopes=["workspace.read"]),
    )

    hidden = tool_payload(server, "workspace_read", {"path": ".env"})
    traversal = tool_payload(server, "workspace_read", {"path": "../outside.txt"})
    symlink = tool_payload(server, "workspace_read", {"path": "escape.txt"})
    oversized = tool_payload(server, "workspace_read", {"path": "huge.txt"})

    assert hidden["result"] == "error"
    assert traversal["failure_reason"] == "Path must remain within the configured workspace"
    assert symlink["failure_reason"] == "Symbolic links are not accessible"
    assert oversized["failure_reason"] == f"File exceeds {MAX_FILE_BYTES} byte read limit"


def test_workspace_analyze_is_governed_read_only_and_audited(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("def bad(:  \n", encoding="utf-8")
    authority = SovereignAuthority(
        owner_id="user:alice",
        policy=allow_policy(ProtectedOperation.WORKSPACE_ANALYZE),
    )
    authority.initialize()
    server, authority = make_server(
        tmp_path,
        policy=allow_policy(ProtectedOperation.WORKSPACE_ANALYZE),
        context_factory=lambda current: trusted_context(current, scopes=["workspace.analyze"]),
    )

    result = tool_payload(server, "workspace_analyze", {"path": "broken.py"})

    assert result["diagnostics"][0]["rule"] == "syntax-error"
    assert any(item["rule"] == "trailing-whitespace" for item in result["diagnostics"])
    assert result["writeAccess"].startswith("disabled")
    assert last_mcp_event(authority).payload["result"] == "success"


def test_repo_status_never_claims_clean_without_worktree_evidence(tmp_path: Path) -> None:
    authority = SovereignAuthority(
        owner_id="user:alice",
        policy=allow_policy(ProtectedOperation.WORKSPACE_REPO_STATUS),
    )
    authority.initialize()
    server, _ = make_server(
        tmp_path,
        policy=allow_policy(ProtectedOperation.WORKSPACE_REPO_STATUS),
        context_factory=lambda current: trusted_context(current, scopes=["workspace.repo_status"]),
    )

    result = tool_payload(server, "workspace_repo_status")

    assert result["clean"] is None
    assert result["working_tree_status"] == "unverified"
    assert result["shell_access"].startswith("disabled")


def test_adapter_fails_closed_if_context_provider_raises(tmp_path: Path) -> None:
    authority = SovereignAuthority(owner_id="user:alice")
    authority.initialize()

    def broken_provider(_operation, _resource):
        raise RuntimeError("provider unavailable")

    adapter = MCPAuthorityAdapter(
        workspace=tmp_path,
        mode="offline",
        authority=authority,
        authorization_context_provider=broken_provider,
    )
    result = adapter.call_tool(1, {"name": "workspace_list", "arguments": {}})
    assert result.is_error is True
    assert result.payload["result"] == "denied"


def test_invalid_workspace_configuration_is_rejected(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist"
    with pytest.raises((OSError, ValueError)):
        WorkspaceExecutor(missing)
