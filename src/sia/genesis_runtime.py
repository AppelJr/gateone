"""Local Genesis → GateOne composition root.

This composes the strict v3 adapter with the concrete SQLite trust providers.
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
from sia.authorization_receipt import GateAuthorizationReceipt, issue_gate_authorization_receipt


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
        """Verify Genesis v3 against durable local trust, then ask GateOne."""
        return authorize_genesis_envelope(
            self._authority,
            envelope,
            request,
            **self._trust_store.callbacks(),
            now=now,
            max_age_seconds=max_age_seconds,
            max_future_skew_seconds=max_future_skew_seconds,
        )
    def authorize_and_issue_receipt(
        self,
        envelope: Mapping[str, Any],
        request: OperationRequest,
        *,
        signer,
        audiences: tuple[str, ...] = ("sovereignty-ai-gate", "devassist420", "sovereignty-ai-studio", "git-sovereign"),
        lifetime_seconds: int = 120,
        now: datetime | None = None,
    ) -> tuple[GenesisGateResult, GateAuthorizationReceipt | None]:
        """Authorize Genesis v3 and issue a receipt only after an ALLOW.

        The signer is an owner-controlled ML-DSA-87 callback. This runtime
        never generates, stores, or exports a private key.
        """
        if not callable(signer):
            raise ValueError("owner-controlled ML-DSA-87 signer is required")
        result = self.authorize(envelope, request, now=now)
        if result.accepted is not True or result.authorization is None:
            return result, None
        constraints = envelope.get("constraints")
        if not isinstance(constraints, Mapping):
            raise ValueError("validated Genesis constraints are unavailable")
        raw_scopes = constraints.get("scope")
        if not isinstance(raw_scopes, (list, tuple)) or not raw_scopes or not all(
            isinstance(scope, str) and scope for scope in raw_scopes
        ):
            raise ValueError("validated Genesis scopes are unavailable")
        if not isinstance(result.envelope_digest, str) or len(result.envelope_digest) != 128:
            raise ValueError("validated Genesis BLAKE3-512 digest is unavailable")
        receipt = issue_gate_authorization_receipt(
            result.authorization,
            task_id=result.envelope_id,
            task_digest=result.envelope_digest,
            identity_id=str(envelope.get("actor", "")),
            scopes=tuple(raw_scopes),
            signer=signer,
            audiences=audiences,
            lifetime_seconds=lifetime_seconds,
            now=now,
            authorization_id=str(envelope.get("approval_id", "")),
        )
        return result, receipt

