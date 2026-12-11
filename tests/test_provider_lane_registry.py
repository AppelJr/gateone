from __future__ import annotations

import pytest

from sia.providers.lane_registry import ProviderLane, ProviderLaneError, ProviderLaneRegistry


def make_lane(**overrides):
    values = {
        "lane_id": "lane-openai",
        "provider_id": "provider:openai",
        "connector_id": "connector:openai-v1",
        "credential_ref": "secret-store://provider/openai",
        "policy_id": "policy:openai",
        "provenance_policy": "provenance:receipt-required",
        "jurisdiction": "jurisdiction:owner-configured",
        "scopes": frozenset({"provider.call", "context.release"}),
        "model_ids": frozenset({"openai:model-configured"}),
    }
    values.update(overrides)
    return ProviderLane(**values)


def test_exact_lane_selection_checks_model_and_scopes():
    registry = ProviderLaneRegistry()
    configured = make_lane()
    registry.register(configured)
    assert registry.authorize_selection(
        configured.provider_id,
        required_scopes=frozenset({"provider.call"}),
        model_id="openai:model-configured",
    ) == configured
    with pytest.raises(ProviderLaneError, match="scopes exceed"):
        registry.authorize_selection(
            configured.provider_id,
            required_scopes=frozenset({"provider.call", "memory.read"}),
            model_id="openai:model-configured",
        )
    with pytest.raises(ProviderLaneError, match="not explicitly enabled"):
        registry.authorize_selection(
            configured.provider_id,
            required_scopes=frozenset({"provider.call"}),
            model_id="openai:model-other",
        )


def test_lanes_do_not_inherit_credentials_or_permissions():
    registry = ProviderLaneRegistry()
    first = make_lane()
    second = make_lane(
        lane_id="lane-anthropic",
        provider_id="provider:anthropic",
        connector_id="connector:anthropic-v1",
        credential_ref="secret-store://provider/anthropic",
        policy_id="policy:anthropic",
        scopes=frozenset({"provider.call"}),
        model_ids=frozenset({"anthropic:model-configured"}),
    )
    registry.register(first)
    registry.register(second)
    assert registry.get(first.provider_id).credential_ref != registry.get(second.provider_id).credential_ref
    with pytest.raises(ProviderLaneError, match="scopes exceed"):
        registry.authorize_selection(
            second.provider_id,
            required_scopes=frozenset({"context.release"}),
            model_id="anthropic:model-configured",
        )
    with pytest.raises(ProviderLaneError, match="already has a lane"):
        registry.register(make_lane(lane_id="another-openai-lane"))


def test_unknown_or_disabled_provider_fails_without_fallback():
    registry = ProviderLaneRegistry()
    configured = make_lane()
    registry.register(configured)
    with pytest.raises(ProviderLaneError, match="not configured"):
        registry.get("provider:unknown")
    registry.disable(configured.provider_id)
    with pytest.raises(ProviderLaneError, match="disabled"):
        registry.get(configured.provider_id)


def test_registry_never_accepts_credentials_or_implicit_models():
    with pytest.raises(ValueError, match="credential_ref"):
        make_lane(credential_ref="")
    with pytest.raises(ValueError, match="model_ids"):
        make_lane(model_ids=set())
