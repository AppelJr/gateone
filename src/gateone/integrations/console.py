"""Read-only health bridge to the separately operated Sovereign Console."""
from __future__ import annotations

import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


class ConsoleProbeError(RuntimeError):
    """Raised when the configured Console health endpoint cannot be trusted."""


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConsoleProbeError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


@dataclass(frozen=True)
class ConsoleHealth:
    status: str
    mode: str
    uptime_seconds: int
    tls: bool
    log_rows: int
    log_head: str
    log_valid: bool
    python_version: str


class ConsoleHealthProbe:
    """Fetch only /api/health; never sends credentials or performs writes.

    Loopback HTTP is allowed for same-device deployments. Remote endpoints
    require HTTPS and an explicit hostname allow-list. Redirects are rejected.
    The probe has no API token, Git access, PKI access, or state-mutation methods.
    """

    def __init__(
        self,
        base_url: str,
        *,
        allowed_hosts: frozenset[str] = frozenset(),
        timeout_seconds: float = 3.0,
        maximum_response_bytes: int = 65536,
    ) -> None:
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Console URL must be an absolute HTTP(S) URL")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Console URL must not contain credentials, query, or fragment")
        if parsed.path not in ("", "/"):
            raise ValueError("Console base URL must not include a path")
        host = parsed.hostname.lower()
        normalized_allowlist = frozenset(item.lower() for item in allowed_hosts)
        loopback = host in ("localhost", "127.0.0.1", "::1")
        if not loopback and (parsed.scheme != "https" or host not in normalized_allowlist):
            raise ValueError("remote Console endpoint requires HTTPS and an explicit hostname allow-list")
        if not 0.1 <= timeout_seconds <= 15:
            raise ValueError("timeout must be between 0.1 and 15 seconds")
        if not 1024 <= maximum_response_bytes <= 1024 * 1024:
            raise ValueError("response limit must be between 1 KiB and 1 MiB")
        self._url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "/api/health", "", ""))
        self._timeout = timeout_seconds
        self._maximum = maximum_response_bytes

    def read(self) -> ConsoleHealth:
        request = urllib.request.Request(
            self._url,
            headers={"Accept": "application/json", "User-Agent": "gateone-console-health/1"},
            method="GET",
        )
        try:
            opener = urllib.request.build_opener(_NoRedirect)
            with opener.open(request, timeout=self._timeout) as response:
                if response.status != 200:
                    raise ConsoleProbeError(f"Console health returned HTTP {response.status}")
                raw = response.read(self._maximum + 1)
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            raise ConsoleProbeError(f"Console health endpoint unavailable: {type(exc).__name__}") from exc
        if len(raw) > self._maximum:
            raise ConsoleProbeError("Console health response exceeds size limit")
        try:
            payload = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_no_duplicate_keys,
                parse_constant=lambda item: (_ for _ in ()).throw(
                    ConsoleProbeError(f"invalid JSON constant: {item}")
                ),
            )
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ConsoleProbeError("Console health response is not valid JSON") from exc
        if not isinstance(payload, dict):
            raise ConsoleProbeError("Console health response must be an object")
        log = payload.get("log")
        if not isinstance(log, dict):
            raise ConsoleProbeError("Console health response has no log status")
        status, mode = payload.get("status"), payload.get("mode")
        rows, head, valid = log.get("rows"), log.get("head"), log.get("valid")
        uptime, tls, version = payload.get("uptime_s"), payload.get("tls"), payload.get("python")
        if status not in ("ok", "quarantined", "dehydrating") or mode not in ("offline", "hybrid", "online"):
            raise ConsoleProbeError("Console health status or connectivity mode is invalid")
        if isinstance(rows, bool) or not isinstance(rows, int) or rows < 0:
            raise ConsoleProbeError("Console log row count is invalid")
        if not isinstance(head, str) or len(head) != 64 or any(c not in "0123456789abcdef" for c in head):
            raise ConsoleProbeError("Console log head is invalid")
        if not isinstance(valid, bool) or not isinstance(tls, bool):
            raise ConsoleProbeError("Console log or TLS status is invalid")
        if isinstance(uptime, bool) or not isinstance(uptime, int) or uptime < 0 or not isinstance(version, str):
            raise ConsoleProbeError("Console runtime metadata is invalid")
        if status != "ok" or not valid:
            raise ConsoleProbeError("Console is not healthy: quarantined, dehydrating, or invalid event chain")
        return ConsoleHealth(status, mode, uptime, tls, rows, head, valid, version)
