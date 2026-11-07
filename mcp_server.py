#!/usr/bin/env python3
"""Local-first, newline-delimited JSON-RPC MCP server for GateOne."""

from __future__ import annotations

import json
import sys
from typing import Any

from sia.mcp_authority import MCPAuthorityAdapter

PROTOCOL_VERSION = "2025-03-26"
SERVER_NAME = "gateone"
SERVER_VERSION = "0.1.0"


class SovereignMCPServer:
    """Protocol transport only; all privileged decisions remain in GateOne."""

    def __init__(
        self,
        workspace=None,
        mode: str | None = None,
        authority_adapter: MCPAuthorityAdapter | None = None,
    ) -> None:
        if authority_adapter is not None:
            self.authority_adapter = authority_adapter
        else:
            if workspace is None:
                raise ValueError(
                    "An explicit workspace or preconfigured authority adapter is required"
                )
            self.authority_adapter = MCPAuthorityAdapter(
                workspace=workspace,
                mode=mode or "offline",
            )

    def handle(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Handle one JSON-RPC request. Notifications never receive responses."""
        if not isinstance(request, dict):
            return self._error(None, -32600, "Invalid Request")
        if request.get("jsonrpc") != "2.0":
            return self._error(request.get("id"), -32600, "JSON-RPC version must be 2.0")

        has_id = "id" in request
        request_id = request.get("id")
        if has_id and (
            isinstance(request_id, bool)
            or not isinstance(request_id, (str, int))
            or (isinstance(request_id, str) and len(request_id) > 128)
        ):
            return self._error(None, -32600, "Invalid request id")
        method = request.get("method")
        if not isinstance(method, str) or not method:
            return self._error(request_id if has_id else None, -32600, "Invalid Request")

        # A notification must not trigger a privileged operation whose outcome
        # cannot be observed by the caller.
        if not has_id:
            return None

        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return self._result(
                request_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            )
        if method == "ping":
            return self._result(request_id, {})
        if method == "tools/list":
            if request.get("params", {}) not in ({}, None):
                return self._error(request_id, -32602, "tools/list does not accept parameters")
            return self._result(
                request_id,
                {"tools": self.authority_adapter.tools()},
            )
        if method == "tools/call":
            params = request.get("params")
            if not isinstance(params, dict):
                return self._error(request_id, -32602, "Invalid tool parameters")
            try:
                tool_result = self.authority_adapter.call_tool(request_id, params)
            except (TypeError, ValueError) as error:
                return self._tool_error(request_id, str(error))
            return self._result(request_id, tool_result.to_mcp_result())
        return self._error(request_id, -32601, f"Method not found: {method}")

    @staticmethod
    def _result(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    @classmethod
    def _tool_error(cls, request_id: Any, message: str) -> dict[str, Any]:
        return cls._result(
            request_id,
            {
                "content": [{"type": "text", "text": message}],
                "isError": True,
            },
        )

    @staticmethod
    def _error(request_id: Any, code: int, message: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        }


def main() -> None:
    """Run the newline-delimited stdio MCP transport."""
    # The process workspace is an explicit deployment setting, not caller input.
    import os
    from pathlib import Path

    workspace_value = os.environ.get("SG_MCP_WORKSPACE")
    if not workspace_value:
        print(
            "SG_MCP_WORKSPACE must name an existing local workspace; refusing startup.",
            file=sys.stderr,
        )
        raise SystemExit(2)
    workspace = Path(workspace_value).expanduser()
    if not workspace.exists() or not workspace.is_dir():
        print("SG_MCP_WORKSPACE is not an existing directory; refusing startup.", file=sys.stderr)
        raise SystemExit(2)

    server = SovereignMCPServer(workspace=workspace, mode="offline")
    for line in sys.stdin:
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            print(json.dumps(SovereignMCPServer._error(None, -32700, "Parse error")), flush=True)
            continue
        if not isinstance(request, dict):
            response = SovereignMCPServer._error(None, -32600, "Invalid Request")
        else:
            response = server.handle(request)
        if response is not None:
            print(json.dumps(response, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()
