"""Regression tests for SIA's lazy package exports and audit import graph."""

from __future__ import annotations

import subprocess
import sys

import pytest


@pytest.mark.parametrize(
    "source",
    [
        "import sia.utils.canonical; assert callable(sia.utils.canonical.canonical_bytes)",
        (
            "from sovereignty_core.audit.merkle import MerkleProof, MerkleTree; "
            "assert MerkleProof and MerkleTree"
        ),
        (
            "from sovereignty_core.audit.scar import SCARActor, SCARLedger; "
            "assert SCARActor and SCARLedger"
        ),
        (
            "from sia import (SovereignAuthority, AuthorizationDecision, "
            "AuthorizedContextPacket, IdentityContext, "
            "LocalAuthorityProbeProvider, OperationRequest, ProtectedOperation); "
            "assert all((SovereignAuthority, AuthorizationDecision, "
            "AuthorizedContextPacket, IdentityContext, "
            "LocalAuthorityProbeProvider, OperationRequest, ProtectedOperation))"
        ),
    ],
    ids=[
        "canonical-utility-leaf-import",
        "audit-merkle-import",
        "audit-scar-import",
        "public-sia-exports-remain-compatible",
    ],
)
def test_sia_import_graph_in_fresh_interpreter(source: str) -> None:
    """Each import path must work without relying on pytest's import order."""
    result = subprocess.run(
        [sys.executable, "-c", source],
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, (
        f"Fresh interpreter failed for: {source}\n"
        f"stdout:\n{result.stdout}\n"
        f"stderr:\n{result.stderr}"
    )
