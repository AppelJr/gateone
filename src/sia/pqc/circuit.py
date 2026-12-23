"""Fail-closed loader for the pinned Sovereignty PQC circuit manifest.

This module deliberately does not claim that source submodules are compiled,
bound, or production-active. A source pin is provenance, not an active provider.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping


class CircuitManifestError(ValueError):
    """Raised when the PQC circuit manifest is malformed or unsafe."""


class ProviderUnavailable(RuntimeError):
    """Raised when a requested provider is not explicitly production-active."""


def manifest_path() -> Path:
    repository_manifest = Path(__file__).resolve().parents[3] / "integration" / "pqc-circuit" / "manifest.json"
    packaged_manifest = Path(__file__).with_name("manifest.json")
    if repository_manifest.is_file():
        return repository_manifest
    return packaged_manifest


def load_manifest(path: str | Path | None = None) -> dict[str, Any]:
    source = Path(path) if path is not None else manifest_path()
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CircuitManifestError("PQC circuit manifest cannot be loaded") from exc
    validate_manifest(document)
    return document


def validate_manifest(document: Mapping[str, Any]) -> None:
    if document.get("schema") != "sovereignty.pqc.circuit.v1":
        raise CircuitManifestError("unsupported PQC circuit schema")
    if document.get("status") != "SOURCE_PINNED_RUNTIME_NOT_ACTIVATED":
        raise CircuitManifestError("unexpected circuit activation status")
    repositories = document.get("source_repositories")
    if not isinstance(repositories, list) or len(repositories) != 8:
        raise CircuitManifestError("expected exactly eight pinned source repositories")
    seen: set[str] = set()
    for item in repositories:
        if not isinstance(item, dict):
            raise CircuitManifestError("repository pin must be an object")
        name = item.get("repository")
        commit = item.get("pinned_commit")
        if not isinstance(name, str) or "/" not in name or name in seen:
            raise CircuitManifestError("repository identity is missing or duplicated")
        if not isinstance(commit, str) or len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
            raise CircuitManifestError(f"invalid immutable commit pin for {name}")
        if item.get("runtime_enabled") is not False:
            raise CircuitManifestError("source pin must never imply runtime activation")
        seen.add(name)
    providers = document.get("providers")
    if not isinstance(providers, list):
        raise CircuitManifestError("providers must be a list")
    for provider in providers:
        if not isinstance(provider, dict) or provider.get("production_eligible") is not False:
            raise CircuitManifestError("no provider is production-eligible in this source-only circuit")
    blake3 = next((p for p in providers if p.get("id") == "blake3-qresist"), None)
    if not blake3 or blake3.get("post_quantum_claim") is not False:
        raise CircuitManifestError("BLAKE3 must not be represented as a PQC primitive")
    for quarantined in ("mlkem-libjade", "slhdsa-c"):
        provider = next((p for p in providers if p.get("id") == quarantined), None)
        if not provider or not str(provider.get("state", "")).startswith("QUARANTINED_"):
            raise CircuitManifestError(f"{quarantined} must remain quarantined")


def require_provider_active(manifest: Mapping[str, Any], provider_id: str) -> Mapping[str, Any]:
    providers = manifest.get("providers", [])
    provider = next((p for p in providers if p.get("id") == provider_id), None)
    if provider is None:
        raise ProviderUnavailable(f"unknown provider: {provider_id}")
    if provider.get("state") != "ACTIVE_VERIFIED" or provider.get("production_eligible") is not True:
        raise ProviderUnavailable(f"{provider_id} is not independently verified and activated")
    return provider
