from __future__ import annotations

import ast
import copy
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sia.audit.recorder import AuditRecorder
from sia.authority_gate import (
    AuthorizationDecision,
    CapabilityVerification,
    CapabilityVerifier,
    IdentityContext,
    OperationRequest,
    ProtectedOperation,
)
from sia.authority import SovereignAuthority
from gateone.integrations.oidc import (
    OIDCIdentityVerifier,
    OIDCVerificationError,
    verify_oidc_access_token,
)

MAX_FILE_BYTES = 1_000_000
MAX_LIST_RESULTS = 200
SENSITIVE_SUFFIXES = frozenset({".env", ".key", ".pem", ".p12", ".pfx", ".token"})


@dataclass(frozen=True)
class MCPCallResult:
    payload: dict[str, Any]
    is_error: bool = False

    def to_mcp_result(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "content": [{"type": "text", "text": json.dumps(self.payload, sort_keys=True)}]
        }
        if self.is_error:
            result["isError"] = True
        return result


class WorkspaceExecutor:
    """Bounded, read-only workspace operations."""

    def __init__(self, workspace: Path) -> None:
        self.workspace = workspace.resolve()

    def execute(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if tool_name == "workspace_list":
            return self._list_workspace(arguments.get("path", ""))
        if tool_name == "workspace_read":
            return self._read_workspace(arguments.get("path"))
        if tool_name == "workspace_analyze":
            return self._analyze_workspace(arguments.get("path"))
        if tool_name == "workspace_repo_status":
            return self._repo_status()
        raise ValueError(f"Unknown workspace tool: {tool_name}")

    def _resolve_workspace_path(self, relative_path: Any) -> Path:
        if not isinstance(relative_path, str) or not relative_path:
            raise ValueError("A non-empty relative path is required")
        candidate = (self.workspace / relative_path).resolve()
        try:
            candidate.relative_to(self.workspace)
        except ValueError as error:
            raise ValueError("Path must remain within the configured workspace") from error
        if self._is_restricted(candidate):
            raise ValueError("Hidden and sensitive files cannot be accessed")
        return candidate

    def _is_restricted(self, path: Path) -> bool:
        relative = path.relative_to(self.workspace)
        return any(
            part.startswith(".") for part in relative.parts if part not in {".", ".."}
        ) or path.suffix.lower() in SENSITIVE_SUFFIXES

    def _list_workspace(self, relative_path: Any) -> dict[str, Any]:
        directory = self.workspace if relative_path == "" else self._resolve_workspace_path(relative_path)
        if not directory.is_dir():
            raise ValueError("Path is not a directory")
        files: list[str] = []
        for item in directory.rglob("*"):
            if len(files) >= MAX_LIST_RESULTS:
                break
            resolved = item.resolve()
            if item.is_file() and resolved.is_relative_to(self.workspace) and not self._is_restricted(resolved):
                files.append(str(resolved.relative_to(self.workspace)))
        return {"files": sorted(files), "truncated": len(files) == MAX_LIST_RESULTS}

    def _read_workspace(self, relative_path: Any) -> dict[str, str]:
        file_path = self._resolve_workspace_path(relative_path)
        if not file_path.is_file():
            raise ValueError("Path is not a file")
        if file_path.stat().st_size > MAX_FILE_BYTES:
            raise ValueError(f"File exceeds {MAX_FILE_BYTES} byte read limit")
        return {"path": str(file_path.relative_to(self.workspace)), "content": file_path.read_text("utf-8")}

    def _analyze_workspace(self, relative_path: Any) -> dict[str, Any]:
        file_path = self._resolve_workspace_path(relative_path)
        if not file_path.is_file():
            raise ValueError("Path is not a file")
        if file_path.stat().st_size > MAX_FILE_BYTES:
            raise ValueError(f"File exceeds {MAX_FILE_BYTES} byte read limit")
        content = file_path.read_text("utf-8")
        diagnostics = [
            {"rule": "trailing-whitespace", "line": line_number}
            for line_number, line in enumerate(content.splitlines(), start=1)
            if line.rstrip() != line
        ]
        if file_path.suffix == ".py":
            try:
                ast.parse(content, filename=str(file_path))
            except SyntaxError as error:
                diagnostics.insert(
                    0,
                    {"rule": "syntax-error", "line": error.lineno or 1, "message": error.msg},
                )
        return {
            "path": str(file_path.relative_to(self.workspace)),
            "diagnostics": diagnostics,
            "writeAccess": "disabled; review and apply fixes explicitly in the agent branch",
        }

    def _repo_status(self) -> dict[str, Any]:
        status = {
            "branch": "unknown",
            "commit": "unknown",
            "staged_count": 0,
            "unstaged_count": 0,
            "untracked_count": 0,
            "clean": True,
            "workspace": str(self.workspace),
            "shell_access": "disabled; repository status is read-only",
            "status_source": "filesystem",
        }
        git_dir = self.workspace / ".git"
        head_path = git_dir / "HEAD"
        if not head_path.is_file():
            return status
        head = head_path.read_text("utf-8").strip()
        if not head:
            return status
        if head.startswith("ref: "):
            ref = head.removeprefix("ref: ").strip()
            status["branch"] = ref.split("/", maxsplit=2)[-1] or "unknown"
            ref_path = git_dir / ref
            if ref_path.is_file():
                status["commit"] = ref_path.read_text("utf-8").strip() or "unknown"
            return status
        status["branch"] = "detached"
        status["commit"] = head
        return status


class _DenyAllCapabilityVerifier(CapabilityVerifier):
    """Fail-closed MCP capability verifier until a trusted PQC resolver is injected."""

    def verify_capability(self, request: OperationRequest) -> CapabilityVerification:
        return CapabilityVerification(
            allowed=False,
            reason_code="PQC_CAPABILITY_VERIFIER_NOT_CONFIGURED",
            reason=(
                "No trusted ML-DSA-87 plus Ed25519 capability verifier is configured; "
                "caller-supplied claims are never authorization evidence"
            ),
            capability_id=None,
        )


class MCPAuthorityAdapter:
    """Translate MCP tool calls into governed authority operations."""

    _TOOL_ARGUMENTS = {
        "sovereignty_status": set(),
        "workspace_list": {"path"},
        "workspace_read": {"path"},
        "workspace_analyze": {"path"},
        "workspace_repo_status": set(),
    }
    _WORKSPACE_OPERATIONS = {
        "workspace_list": ProtectedOperation.WORKSPACE_LIST,
        "workspace_read": ProtectedOperation.WORKSPACE_READ,
        "workspace_analyze": ProtectedOperation.WORKSPACE_ANALYZE,
        "workspace_repo_status": ProtectedOperation.WORKSPACE_REPO_STATUS,
    }

    def __init__(
        self,
        *,
        workspace: Path,
        mode: str,
        authority: SovereignAuthority | None = None,
        workspace_executor: WorkspaceExecutor | None = None,
        audit_recorder: AuditRecorder | None = None,
        oidc_issuer: str | None = None,
        oidc_audience: str | None = None,
        oidc_jwks: dict[str, Any] | None = None,
        capability_verifier: CapabilityVerifier | None = None,
    ) -> None:
        self.workspace = workspace.resolve()
        self.mode = mode
        self._oidc_issuer = oidc_issuer
        self._oidc_audience = oidc_audience
        self._oidc_jwks = copy.deepcopy(oidc_jwks) if isinstance(oidc_jwks, dict) else None
        self._identity_verifier = (
            OIDCIdentityVerifier(issuer=oidc_issuer)
            if oidc_issuer and oidc_audience and isinstance(oidc_jwks, dict)
            else None
        )
        self._capability_verifier = capability_verifier or _DenyAllCapabilityVerifier()
        if authority is not None:
            gate = getattr(authority, "_authority_gate", None)
            active_identity_verifier = getattr(gate, "_identity_verifier", None)
            active_capability_verifier = getattr(gate, "_capability_verifier", None)
            if (
                self._identity_verifier is None
                or active_identity_verifier is not self._identity_verifier
                or capability_verifier is None
                or active_capability_verifier is not capability_verifier
            ):
                raise ValueError(
                    "Injected authority must use this adapter's configured OIDC identity "
                    "verifier and the exact explicitly supplied capability verifier"
                )
        self.authority = authority or self._build_default_authority(
            self._identity_verifier, self._capability_verifier
        )
        self.workspace_executor = workspace_executor or WorkspaceExecutor(self.workspace)
        self.audit_recorder = audit_recorder or AuditRecorder(self.authority.ledger)

    @staticmethod
    def _build_default_authority(
        identity_verifier: Any | None,
        capability_verifier: CapabilityVerifier,
    ) -> SovereignAuthority:
        authority = SovereignAuthority(
            owner_id=os.environ.get("SG_MCP_OWNER_ID", "user:mcp"),
            identity_verifier=identity_verifier,
            capability_verifier=capability_verifier,
        )
        authority.initialize()
        return authority

    def tools(self) -> list[dict[str, Any]]:
        return [
            self._tool("sovereignty_status", "Report local server security boundaries.", {}),
            self._tool(
                "workspace_list",
                "List non-hidden, non-sensitive files in the local workspace.",
                {"path": {"type": "string", "description": "Optional relative directory."}},
            ),
            self._tool(
                "workspace_read",
                "Read a bounded UTF-8 text file from the local workspace.",
                {"path": {"type": "string", "description": "Required relative file path."}},
                required=["path"],
            ),
            self._tool(
                "workspace_analyze",
                "Produce read-only syntax and whitespace diagnostics for a workspace file.",
                {"path": {"type": "string", "description": "Required relative file path."}},
                required=["path"],
            ),
            self._tool(
                "workspace_repo_status",
                "Report bounded repository status without exposing shell access.",
                {},
            ),
        ]

    @staticmethod
    def _tool(
        name: str, description: str, properties: dict[str, Any], required: list[str] | None = None
    ) -> dict[str, Any]:
        schema: dict[str, Any] = {
            "type": "object",
            "properties": properties,
            "additionalProperties": False,
        }
        if required:
            schema["required"] = required
        return {"name": name, "description": description, "inputSchema": schema}

    def call_tool(self, request_id: Any, params: Any) -> MCPCallResult:
        safe_request_id = (
            request_id
            if isinstance(request_id, (str, int)) and len(str(request_id)) <= 128
            else "invalid-request-id"
        )
        if not isinstance(params, dict):
            return self._record_invalid_request(safe_request_id, "invalid_params_object")
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or not name or len(name) > 128:
            return self._record_invalid_request(safe_request_id, "invalid_tool_name")
        if not isinstance(arguments, dict):
            return self._record_invalid_request(safe_request_id, "invalid_tool_arguments")
        allowed_arguments = self._TOOL_ARGUMENTS.get(name)
        if allowed_arguments is None:
            return self._record_invalid_request(safe_request_id, "unknown_tool")
        if set(arguments) - allowed_arguments:
            return self._record_invalid_request(safe_request_id, "unsupported_tool_arguments")
        if name == "sovereignty_status":
            return MCPCallResult(
                {
                    "mode": self.mode,
                    "workspace": str(self.workspace),
                    "network": "disabled by this MCP server",
                    "identity": (
                        "OIDC ES256 verification configured"
                        if self._identity_verifier is not None
                        else "OIDC not configured; protected operations deny"
                    ),
                    "capabilities": (
                        "deny; ML-DSA-87 plus Ed25519 verifier not configured"
                        if isinstance(self._capability_verifier, _DenyAllCapabilityVerifier)
                        else "delegated to configured capability verifier"
                    ),
                    "credential_handling": (
                        "access tokens are verified in memory and excluded from audit evidence"
                    ),
                }
            )

        untrusted_claims = any(
            key in params for key in ("identity", "capability", "parent_capability")
        )
        if untrusted_claims:
            # Do not trust or log caller-constructed authorization claims. Convert
            # the request into an auditable anonymous denial instead of raising
            # before the authority/evidence boundary.
            identity = None
            capability = None
            parent_capability = None
        else:
            identity = self._authenticate_identity(params.get("identity_token"))
            capability = self._opaque_capability_token(params.get("capability_token"))
            parent_capability = self._opaque_capability_token(
                params.get("parent_capability_token"), optional=True
            )
        request = OperationRequest(
            operation=self._WORKSPACE_OPERATIONS[name],
            identity=identity,
            capability=capability,
            parent_capability=parent_capability,
            requester_id=identity.identity_id if identity is not None else "",
            resource_id=self._resource_id(name, arguments),
            metadata={
                "tool_name": name,
                "arguments": dict(arguments),
                "untrusted_claims_rejected": untrusted_claims,
                "identity_token_present": isinstance(params.get("identity_token"), str),
                "capability_token_present": isinstance(params.get("capability_token"), str),
            },
        )
        decision = self.authority.authorize_operation(request)
        if not decision.allowed:
            denial = self._decision_payload(
                request_id=safe_request_id,
                request=request,
                decision=decision,
                result="denied",
                failure_reason=decision.reason,
            )
            self.audit_recorder.record_mcp_operation(
                actor_id=request.requester_id or "anonymous",
                event_type="mcp.operation",
                payload=denial,
            )
            return MCPCallResult(denial, is_error=True)
        try:
            payload = self.workspace_executor.execute(name, arguments)
        except (OSError, UnicodeDecodeError, ValueError) as error:
            failure = self._decision_payload(
                request_id=safe_request_id,
                request=request,
                decision=decision,
                result="error",
                failure_reason=str(error),
            )
            self.audit_recorder.record_mcp_operation(
                actor_id=request.requester_id or "anonymous",
                event_type="mcp.operation",
                payload=failure,
            )
            return MCPCallResult(failure, is_error=True)

        self.audit_recorder.record_mcp_operation(
            actor_id=request.requester_id or "anonymous",
            event_type="mcp.operation",
            payload=self._decision_payload(
                request_id=safe_request_id,
                request=request,
                decision=decision,
                result="success",
            ),
        )
        return MCPCallResult(payload)

    @staticmethod
    def _resource_id(tool_name: str, arguments: dict[str, Any]) -> str:
        if tool_name == "workspace_repo_status":
            return "."
        return str(arguments.get("path", ".") or ".")

    def _record_invalid_request(self, request_id: Any, reason_code: str) -> MCPCallResult:
        """Persist a minimal denial receipt before returning malformed-request errors."""
        request = OperationRequest(
            operation="MCP_INVALID_REQUEST",
            identity=None,
            capability=None,
            requester_id="",
            resource_id=".",
            metadata={"validation_error": reason_code},
        )
        gate = getattr(self.authority, "_authority_gate", None)
        policy = getattr(gate, "_policy", None)
        policy_hash = getattr(policy, "policy_hash", "unknown")
        decision = AuthorizationDecision(
            allowed=False,
            operation="MCP_INVALID_REQUEST",
            reason_code="MCP_REQUEST_INVALID",
            reason=reason_code,
            capability_id=None,
            policy_hash=policy_hash,
        )
        evidence = getattr(self.authority, "_authority_evidence", None)
        if evidence is None:
            raise RuntimeError("MCP denial evidence backend is unavailable; refusing request")
        sequence = evidence.record_decision(request, decision)
        decision = AuthorizationDecision(
            allowed=False,
            operation=decision.operation,
            reason_code=decision.reason_code,
            reason=decision.reason,
            capability_id=None,
            policy_hash=decision.policy_hash,
            evidence_sequence=sequence,
        )
        payload = self._decision_payload(
            request_id=request_id,
            request=request,
            decision=decision,
            result="denied",
            failure_reason=reason_code,
        )
        self.audit_recorder.record_mcp_operation(
            actor_id="anonymous",
            event_type="mcp.operation",
            payload=payload,
        )
        return MCPCallResult(payload, is_error=True)

    def _authenticate_identity(self, token: Any | None) -> IdentityContext | None:
        # Invalid or unconfigured credentials become anonymous denials so the
        # authority gate and audit recorder still receive the attempted operation.
        if (
            not isinstance(token, str)
            or not token
            or self._identity_verifier is None
            or not self._oidc_issuer
            or not self._oidc_audience
            or not isinstance(self._oidc_jwks, dict)
        ):
            return None
        try:
            principal = verify_oidc_access_token(
                token,
                jwks=self._oidc_jwks,
                issuer=self._oidc_issuer,
                audience=self._oidc_audience,
            )
        except OIDCVerificationError:
            return None
        return principal.identity_context()

    @staticmethod
    def _opaque_capability_token(token: Any | None, *, optional: bool = False) -> str | None:
        if token is None:
            return None
        if not isinstance(token, str) or not token or len(token) > 8192:
            return None
        return token

    @staticmethod
    def _decision_payload(
        *,
        request_id: Any,
        request: OperationRequest,
        decision,
        result: str,
        failure_reason: str | None = None,
    ) -> dict[str, Any]:
        identity_id = request.identity.identity_id if request.identity is not None else None
        return {
            "request_id": request_id,
            "operation": request.operation_name,
            "identity_id": identity_id,
            "capability_id": decision.capability_id,
            "policy_hash": decision.policy_hash,
            "decision": decision.reason_code,
            "result": result,
            "failure_reason": failure_reason,
        }
