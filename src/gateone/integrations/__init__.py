"""Explicit adapters between GateOne and independently governed services."""

from gateone.integrations.console import ConsoleHealth, ConsoleHealthProbe, ConsoleProbeError
from gateone.integrations.oidc import (
    OIDCPrincipal,
    OIDCVerificationError,
    OIDCIdentityVerifier,
    verify_oidc_access_token,
)

__all__ = [
    "ConsoleHealth",
    "ConsoleHealthProbe",
    "ConsoleProbeError",
    "OIDCPrincipal",
    "OIDCVerificationError",
    "OIDCIdentityVerifier",
    "verify_oidc_access_token",
]
