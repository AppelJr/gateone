from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from gateone.integrations.console import ConsoleHealthProbe, ConsoleProbeError


class HealthHandler(BaseHTTPRequestHandler):
    body = {
        "status": "ok", "mode": "hybrid", "uptime_s": 42, "tls": False,
        "log": {"rows": 4, "head": "a" * 64, "valid": True, "error": None},
        "python": "3.12.12",
    }

    def do_GET(self):
        if self.path != "/api/health":
            self.send_error(404)
            return
        raw = json.dumps(self.body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_args):
        pass


@pytest.fixture
def health_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), HealthHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_console_health_is_read_only_and_reports_verified_state(health_server):
    result = ConsoleHealthProbe(health_server).read()
    assert result.status == "ok"
    assert result.log_valid is True
    assert result.log_rows == 4


def test_quarantined_console_fails_closed(health_server):
    HealthHandler.body = dict(HealthHandler.body, status="quarantined")
    try:
        with pytest.raises(ConsoleProbeError, match="not healthy"):
            ConsoleHealthProbe(health_server).read()
    finally:
        HealthHandler.body = {
            "status": "ok", "mode": "hybrid", "uptime_s": 42, "tls": False,
            "log": {"rows": 4, "head": "a" * 64, "valid": True, "error": None},
            "python": "3.12.12",
        }


def test_remote_http_is_rejected():
    with pytest.raises(ValueError, match="HTTPS"):
        ConsoleHealthProbe("http://console.example.test")


def test_remote_https_requires_allowlist():
    with pytest.raises(ValueError, match="allow-list"):
        ConsoleHealthProbe("https://console.example.test")
    probe = ConsoleHealthProbe(
        "https://console.example.test", allowed_hosts=frozenset({"console.example.test"})
    )
    assert probe is not None


def test_credentials_in_console_url_are_rejected():
    with pytest.raises(ValueError, match="credentials"):
        ConsoleHealthProbe("http://admin:secret@127.0.0.1:8420")


def test_redirects_are_not_followed():
    class RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/secret")
            self.end_headers()
        def log_message(self, *_args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(ConsoleProbeError, match="unavailable"):
            ConsoleHealthProbe(f"http://127.0.0.1:{server.server_address[1]}").read()
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()
