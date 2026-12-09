"""Local Genesis → GateOne composition root.

This composes the strict v2 adapter with the concrete SQLite trust providers.
Provisioning remains an offline owner operation; this module exposes no HTTP,
MCP, provider, or network provisioning endpoint.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

from sia.authority import SovereignAuthority
from sia.authority_gate import OperationRequest
from sia.genesis_adapter import GenesisGateResult, authorize_genesis_envelope
from sia.production_trust import ProductionTrustStore


class LocalGenesisGateRuntime:
    """Compose Genesis validation, local trust providers, and GateOne authority."""

    def __init__(
        self,
        authority: SovereignAuthority,
        database_path: str | Path,
    ) -> None:
        if not callable(getattr(authority, "authorize_operation", None)):
            raise TypeError("authority must implement authorize_operation")
        self._authority = authority
        self._trust_store = ProductionTrustStore(database_path)

    @property
    def trust_store(self) -> ProductionTrustStore:
        """Return the local trust store for offline owner provisioning only."""
        return self._trust_store

    def authorize(
        self,
        envelope: Mapping[str, Any],
        request: OperationRequest,
        *,
        now: datetime | None = None,
        max_age_seconds: int = 300,
        max_future_skew_seconds: int = 30,
    ) -> GenesisGateResult:
        """Verify Genesis v2 against durable local trust, then ask GateOne."""
        return authorize_genesis_envelope(
            self._authority,
            envelope,
            request,
            **self._trust_store.callbacks(),
            now=now,
            max_age_seconds=max_age_seconds,
            max_future_skew_seconds=max_future_skew_seconds,
        )
