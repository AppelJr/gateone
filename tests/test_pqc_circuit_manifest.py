from __future__ import annotations

import json
from pathlib import Path

import pytest

from sia.pqc.circuit import (
    CircuitManifestError,
    ProviderUnavailable,
    load_manifest,
    require_provider_active,
    validate_manifest,
    manifest_path,
)


def test_manifest_loads_and_has_eight_pinned_sources():
    manifest = load_manifest()
    assert len(manifest["source_repositories"]) == 8
    assert manifest["status"] == "SOURCE_PINNED_RUNTIME_NOT_ACTIVATED"


def test_all_source_pins_are_immutable_and_not_runtime_activation():
    manifest = load_manifest()
    for source in manifest["source_repositories"]:
        assert len(source["pinned_commit"]) == 40
        assert source["runtime_enabled"] is False


def test_both_unready_providers_remain_quarantined():
    manifest = load_manifest()
    for provider_id in ("mlkem-libjade", "slhdsa-c"):
        with pytest.raises(ProviderUnavailable):
            require_provider_active(manifest, provider_id)


def test_no_provider_is_implicitly_active():
    manifest = load_manifest()
    for provider in manifest["providers"]:
        with pytest.raises(ProviderUnavailable):
            require_provider_active(manifest, provider["id"])


def test_manifest_rejects_blake3_as_pqc():
    manifest = load_manifest()
    altered = json.loads(json.dumps(manifest))
    next(p for p in altered["providers"] if p["id"] == "blake3-qresist")["post_quantum_claim"] = True
    with pytest.raises(CircuitManifestError):
        validate_manifest(altered)


def test_manifest_rejects_unpinned_source():
    manifest = load_manifest()
    altered = json.loads(json.dumps(manifest))
    altered["source_repositories"][0]["pinned_commit"] = "main"
    with pytest.raises(CircuitManifestError):
        validate_manifest(altered)


def test_wheel_packaged_manifest_is_available_and_matches_repository_source():
    packaged = manifest_path()
    assert packaged.is_file()
    repository_source = Path(__file__).resolve().parents[1] / "integration" / "pqc-circuit" / "manifest.json"
    if repository_source.is_file():
        assert json.loads(packaged.read_text(encoding="utf-8")) == json.loads(
            repository_source.read_text(encoding="utf-8")
        )
