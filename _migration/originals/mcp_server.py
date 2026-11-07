#!/usr/bin/env python3
"""Compatibility launcher for the canonical GateOne MCP entry point.

This migration path intentionally contains no independent server or authority
implementation. New integrations must import or execute the repository-root
mcp_server.py module.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]


def main() -> None:
    """Delegate to the single canonical MCP stdio entry point."""
    root = str(REPOSITORY_ROOT)
    if root not in sys.path:
        sys.path.insert(0, root)
    from mcp_server import main as canonical_main

    canonical_main()


if __name__ == "__main__":
    main()
