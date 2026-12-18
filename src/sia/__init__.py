"""
Sovereignty AI Gate (SIA) — User-rooted authority framework.

This package provides deterministic, offline-first AI governance:
authority management, delegation, conformance, memory, audit, and
import/export of signed authority bundles.

Public exports are resolved lazily. Importing a leaf module such as
`sia.utils.canonical` must not initialize the top-level authority
orchestration graph: audit modules also depend on SIA utilities, and eager
exports here would create an import cycle.
"""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sia.authority import SovereignAuthority
    from sia.authority_gate import (
        AuthorizationDecision,
        AuthorizedContextPacket,
        IdentityContext,
        LocalAuthorityProbeProvider,
        OperationRequest,
        ProtectedOperation,
    )

__all__ = [
    "AuthorizationDecision",
    "AuthorizedContextPacket",
    "IdentityContext",
    "LocalAuthorityProbeProvider",
    "OperationRequest",
    "ProtectedOperation",
    "SovereignAuthority",
]
__version__ = "0.1.0"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "SovereignAuthority": ("sia.authority", "SovereignAuthority"),
    "AuthorizationDecision": ("sia.authority_gate", "AuthorizationDecision"),
    "AuthorizedContextPacket": ("sia.authority_gate", "AuthorizedContextPacket"),
    "IdentityContext": ("sia.authority_gate", "IdentityContext"),
    "LocalAuthorityProbeProvider": (
        "sia.authority_gate",
        "LocalAuthorityProbeProvider",
    ),
    "OperationRequest": ("sia.authority_gate", "OperationRequest"),
    "ProtectedOperation": ("sia.authority_gate", "ProtectedOperation"),
}


def __getattr__(name: str) -> Any:
    """Resolve a documented public export only when it is requested."""
    try:
        module_name, attribute_name = _LAZY_EXPORTS[name]
    except KeyError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None

    value = getattr(import_module(module_name), attribute_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    """Include lazy public exports in interactive module inspection."""
    return sorted(set(globals()) | set(__all__))
