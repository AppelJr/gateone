import json
from pathlib import Path

import pytest

from mcp_server import SovereignMCPServer, _load_oidc_configuration


def _write_jwks(path: Path) -> None:
    path.write_text(
        json.dumps({
            "keys": [{
                "kty": "EC",
                "crv": "P-256",
                "alg": "ES256",
                "use": "sig",
                "kid": "pinned-key",
                "x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
                "y": "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
            }]
        }),
        encoding="utf-8",
    )
    path.chmod(0o600)


def test_oidc_config_is_optional_when_all_settings_are_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("SG_MCP_OIDC_ISSUER", "SG_MCP_OIDC_AUDIENCE", "SG_MCP_OIDC_JWKS_FILE"):
        monkeypatch.delenv(name, raising=False)
    assert _load_oidc_configuration() == {}


def test_partial_oidc_config_fails_startup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SG_MCP_OIDC_ISSUER", "https://issuer.example")
    monkeypatch.delenv("SG_MCP_OIDC_AUDIENCE", raising=False)
    monkeypatch.delenv("SG_MCP_OIDC_JWKS_FILE", raising=False)
    with pytest.raises(RuntimeError, match="OIDC configuration is partial"):
        _load_oidc_configuration()


def test_oidc_config_loads_only_pinned_local_jwks_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    jwks_path = tmp_path / "jwks.json"
    _write_jwks(jwks_path)
    monkeypatch.setenv("SG_MCP_OIDC_ISSUER", "https://issuer.example")
    monkeypatch.setenv("SG_MCP_OIDC_AUDIENCE", "gateone-mcp")
    monkeypatch.setenv("SG_MCP_OIDC_JWKS_FILE", str(jwks_path))
    config = _load_oidc_configuration()
    assert config["oidc_issuer"] == "https://issuer.example"
    assert config["oidc_audience"] == "gateone-mcp"
    assert config["oidc_jwks"]["keys"][0]["kid"] == "pinned-key"


def test_oidc_config_rejects_group_or_world_writable_jwks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    jwks_path = tmp_path / "jwks.json"
    _write_jwks(jwks_path)
    jwks_path.chmod(0o666)
    monkeypatch.setenv("SG_MCP_OIDC_ISSUER", "https://issuer.example")
    monkeypatch.setenv("SG_MCP_OIDC_AUDIENCE", "gateone-mcp")
    monkeypatch.setenv("SG_MCP_OIDC_JWKS_FILE", str(jwks_path))
    with pytest.raises(RuntimeError, match="must not be group- or world-writable"):
        _load_oidc_configuration()


def test_stdio_mcp_entrypoint_wires_oidc_config_and_denies_missing_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    jwks_path = tmp_path / "jwks.json"
    _write_jwks(jwks_path)
    monkeypatch.setenv("SG_MCP_OIDC_ISSUER", "https://issuer.example")
    monkeypatch.setenv("SG_MCP_OIDC_AUDIENCE", "gateone-mcp")
    monkeypatch.setenv("SG_MCP_OIDC_JWKS_FILE", str(jwks_path))
    server = SovereignMCPServer(workspace=tmp_path)
    assert server.authority_adapter._identity_verifier is not None

    response = server.handle({
        "jsonrpc": "2.0",
        "id": "stdio-mcp-test",
        "method": "tools/call",
        "params": {
            "name": "workspace_list",
            "arguments": {},
        },
    })
    assert response is not None
    assert response["result"]["isError"] is True



def test_malformed_stdio_tool_params_are_denied_and_audited(tmp_path: Path) -> None:
    server = SovereignMCPServer(workspace=tmp_path)
    response = server.handle({
        "jsonrpc": "2.0",
        "id": "malformed-stdio-call",
        "method": "tools/call",
        "params": None,
    })
    assert response is not None
    assert response["result"]["isError"] is True
    assert "MCP_REQUEST_INVALID" in response["result"]["content"][0]["text"]
    server.authority_adapter.authority.verify_ledger()
