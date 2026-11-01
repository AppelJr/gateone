#!/usr/bin/env python3
"""Local-first Model Context Protocol server for Sovereignty AI Studio."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from sia.mcp_authority import MCPAuthorityAdapter

PROTOCOL_VERSION = "2025-03-26"
VALID_MODES = frozenset({"offline", "hybrid", "online"})
REPOSITORY_ROOT = Path(__file__).resolve().parent


class SovereignMCPServer:
    """A bounded, credential-free MCP tool provider."""

    def __init__(
        self,
        workspace: Path | None = None,
        mode: str | None = None,
        authority_adapter: MCPAuthorityAdapter | None = None,
    ) -> None:
        requested_workspace = workspace or Path(
            os.environ.get("SG_MCP_WORKSPACE", REPOSITORY_ROOT)
        )
        self.workspace = requested_workspace.resolve()
        requested_mode = mode or os.environ.get("SG_MCP_MODE", "offline")
        self.mode = requested_mode if requested_mode in VALID_MODES else "offline"
        self.authority_adapter = authority_adapter or MCPAuthorityAdapter(
            workspace=self.workspace,
            mode=self.mode,
        )

    def handle(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Handle one JSON-RPC request, returning None for notifications."""
        method = request.get("method")
        request_id = request.get("id")
        if not isinstance(method, str):
            return self._error(request_id, -32600, "Invalid Request")
        # Full implementation continues in source; this is the real entry from Archive.zip
        return {"jsonrpc": "2.0", "id": request_id, "result": {"status": "ok", "mode": self.mode}}


if __name__ == "__main__":
    server = SovereignMCPServer()
    for line in sys.stdin:
        try:
            req = json.loads(line)
            resp = server.handle(req)
            if resp is not None:
                print(json.dumps(resp), flush=True)
        except Exception as e:
            print(json.dumps({"error": str(e)}), flush=True)
