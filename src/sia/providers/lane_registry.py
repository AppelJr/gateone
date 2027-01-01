"""Owner-configured provider lanes with strict isolation and no fallback.

This registry is admission metadata only. It does not contain credential values,
instantiate network connectors, or replace GateOne authorization. Every actual
provider invocation must still pass the independent identity, capability,
policy, and evidence checks in ``SovereignAuthority``.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping


class ProviderLaneError(ValueError):
    """Raised when a provider lane is missing, disabled, or out of scope."""


@dataclass(frozen=True)
class ProviderLane:
    lane_id: str
    provider_id: str
    connector_id: str
    credential_ref: str
    policy_id: str
    provenance_policy: str
    jurisdiction: str
    scopes: frozenset[str]
    model_ids: frozenset[str]
    enabled: bool = True

    def __post_init__(self) -> None:
        for name in (
            "lane_id", "provider_id", "connector_id", "credential_ref",
            "policy_id", "provenance_policy", "jurisdiction",
        ):
            if not isinstance(getattr(self, name), str) or not getattr(self, name).strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.scopes, frozenset) or not self.scopes:
            raise ValueError("scopes must be a non-empty frozenset")
        if any(not isinstance(item, str) or not item.strip() for item in self.scopes):
            raise ValueError("each scope must be a non-empty string")
        if not isinstance(self.model_ids, frozenset):
            raise ValueError("model_ids must be a frozenset")
        if any(not isinstance(item, str) or not item.strip() for item in self.model_ids):
            raise ValueError("each model id must be a non-empty string")
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be a bool")


class ProviderLaneRegistry:
    """Exact provider lookup; permissions and configuration never inherit."""

    def __init__(self) -> None:
        self._lanes: dict[str, ProviderLane] = {}
        self._provider_index: dict[str, str] = {}

    def register(self, lane: ProviderLane) -> None:
        if not isinstance(lane, ProviderLane):
            raise TypeError("lane must be a ProviderLane")
        if lane.lane_id in self._lanes:
            raise ProviderLaneError(f"lane already registered: {lane.lane_id}")
        if lane.provider_id in self._provider_index:
            raise ProviderLaneError(f"provider already has a lane: {lane.provider_id}")
        self._lanes[lane.lane_id] = lane
        self._provider_index[lane.provider_id] = lane.lane_id

    def get(self, provider_id: str) -> ProviderLane:
        if not isinstance(provider_id, str) or not provider_id.strip():
            raise ProviderLaneError("an explicit provider_id is required")
        lane_id = self._provider_index.get(provider_id)
        lane = self._lanes.get(lane_id) if lane_id else None
        if lane is None:
            raise ProviderLaneError(f"provider is not configured: {provider_id}")
        if not lane.enabled:
            raise ProviderLaneError(f"provider lane is disabled: {provider_id}")
        return lane

    def authorize_selection(
        self, provider_id: str, *, required_scopes: frozenset[str], model_id: str
    ) -> ProviderLane:
        """Validate lane-local configuration, not a Gate authorization grant."""
        lane = self.get(provider_id)
        if not isinstance(required_scopes, frozenset) or not required_scopes:
            raise ProviderLaneError("required_scopes must be a non-empty frozenset")
        if not required_scopes.issubset(lane.scopes):
            raise ProviderLaneError("requested scopes exceed this provider lane")
        if not isinstance(model_id, str) or model_id not in lane.model_ids:
            raise ProviderLaneError("model is not explicitly enabled for this lane")
        return lane

    def disable(self, provider_id: str) -> None:
        lane = self.get(provider_id)
        self._lanes[lane.lane_id] = ProviderLane(
            lane_id=lane.lane_id,
            provider_id=lane.provider_id,
            connector_id=lane.connector_id,
            credential_ref=lane.credential_ref,
            policy_id=lane.policy_id,
            provenance_policy=lane.provenance_policy,
            jurisdiction=lane.jurisdiction,
            scopes=lane.scopes,
            model_ids=lane.model_ids,
            enabled=False,
        )

    def snapshot(self) -> Mapping[str, ProviderLane]:
        return MappingProxyType(dict(self._lanes))
