from __future__ import annotations

import ast
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from sia.audit.recorder import AuditRecorder
from sia.authority_gate import (
    CapabilityRecord,
    IdentityContext,
    OperationRequest,
    ProtectedOperation,
)
from sia.authority import SovereignAuthority

MAX_FILE_BYTES = 1_000_000
MAX_LIST_RESULTS = 200
MAX_DIRECTORY_ENTRIES = 5_000
MAX_RELATIVE_PATH_LENGTH = 4_096
SENSITIVE_SUFFIXES = frozenset(
    {".key", ".pem", ".p12", ".pfx", ".token", ".p8"}
)
SENSITIVE_NAMES = frozenset(
    {"id_rsa", "id_ed25519", "credentials", "credentials.json"}
)


@dataclass(frozen=True)
class TrustedAuthorizationContext:
    """Identity and capability resolved by a trusted server-side provider.

    Instances must be created by the local authentication/capability boundary.
    They are never deserialized from MCP request parameters.
    """

    identity: IdentityContext | None
    capability: CapabilityRecord | Any | None
    parent_capability: CapabilityRecord | Any | None = None


AuthorizationContextProvider = Callable[
    [ProtectedOperation, str], TrustedAuthorizationContext
]


@dataclass(frozen=True)
class MCPCallResult:
    payload: dict[str, Any]
    is_error: bool = False

    def to_mcp_result(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(self.payload, sort_keys=True),
                }
            ]
        }
        if self.is_error:
            result["isError"] = True
        return result


class WorkspaceExecutor:
    """Bounded, read-only workspace operations."""

    def __init__(self, workspace: Path) -> None:
        self.workspace = Path(workspace).expanduser().resolve(strict=True)
        if not self.workspace.is_dir():
            raise ValueError("Configured workspace must be an existing directory")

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
        if (
            not isinstance(relative_path, str)
            or not relative_path
            or len(relative_path) > MAX_RELATIVE_PATH_LENGTH
            or "\x00" in relative_path
        ):
            raise ValueError("A valid non-empty relative path is required")

        requested = Path(relative_path)
        if requested.is_absolute() or any(part == ".." for part in requested.parts):
            raise ValueError("Path must remain within the configured workspace")

        candidate = self.workspace / requested
        current = self.workspace
        for part in requested.parts:
            if part in {"", "."}:
                continue
            current = current / part
            if current.is_symlink():
                raise ValueError("Symbolic links are not accessible")

        resolved = candidate.resolve(strict=False)
        try:
            resolved.relative_to(self.workspace)
        except ValueError as error:
            raise ValueError(
                "Path must remain within the configured workspace"
            ) from error

        if self._is_restricted(resolved) or any(
            part.startswith(".") for part in requested.parts if part not in {"", "."}
        ):
            raise ValueError("Hidden and sensitive files cannot be accessed")
        return resolved

    def _is_restricted(self, path: Path) -> bool:
        try:
            relative = path.relative_to(self.workspace)
        except ValueError:
            return True
        return (
            any(part.startswith(".") for part in relative.parts)
            or path.suffix.lower() in SENSITIVE_SUFFIXES
            or path.name.lower() in SENSITIVE_NAMES
        )

    @staticmethod
    def _read_bounded(file_path: Path) -> str:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(file_path, flags)
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                raise ValueError("Path is not a regular file")
            if metadata.st_size > MAX_FILE_BYTES:
                raise ValueError(
                    f"File exceeds {MAX_FILE_BYTES} byte read limit"
                )

            chunks: list[bytes] = []
            remaining = MAX_FILE_BYTES + 1
            while remaining:
                chunk = os.read(descriptor, min(65_536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            if len(raw) > MAX_FILE_BYTES:
                raise ValueError(
                    f"File exceeds {MAX_FILE_BYTES} byte read limit"
                )
            return raw.decode("utf-8")
        finally:
            os.close(descriptor)

    def _list_workspace(self, relative_path: Any) -> dict[str, Any]:
        directory = (
            self.workspace
            if relative_path == ""
            else self._resolve_workspace_path(relative_path)
        )
        if not directory.is_dir() or directory.is_symlink():
            raise ValueError("Path is not an accessible directory")

        files: list[str] = []
        pending = [directory]
        visited = 0
        truncated = False

        while pending:
            current = pending.pop()
            try:
                entries = list(os.scandir(current))
            except OSError:
                continue

            for entry in entries:
                visited += 1
                if visited > MAX_DIRECTORY_ENTRIES:
                    truncated = True
                    pending.clear()
                    break
                if entry.name.startswith(".") or entry.is_symlink():
                    continue
                try:
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(Path(entry.path))
                    elif entry.is_file(follow_symlinks=False):
                        item = Path(entry.path)
                        if not self._is_restricted(item):
                            files.append(
                                str(item.relative_to(self.workspace))
                            )
                            if len(files) >= MAX_LIST_RESULTS:
                                truncated = bool(pending or len(entries) > 0)
                                pending.clear()
                                break
                except OSError:
                    continue

        return {"files": sorted(files), "truncated": truncated}

    def _read_workspace(self, relative_path: Any) -> dict[str, str]:
        file_path = self._resolve_workspace_path(relative_path)
        content = self._read_bounded(file_path)
        return {
            "path": str(file_path.relative_to(self.workspace)),
            "content": content,
        }

    def _analyze_workspace(self, relative_path: Any) -> dict[str, Any]:
        file_path = self._resolve_workspace_path(relative_path)
        content = self._read_bounded(file_path)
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
                    {
                        "rule": "syntax-error",
                        "line": error.lineno or 1,
                        "message": error.msg,
                    },
                )
        return {
            "path": str(file_path.relative_to(self.workspace)),
            "diagnostics": diagnostics,
            "writeAccess": (
                "disabled; review and apply fixes explicitly in the agent branch"
            ),
        }

    def _repo_status(self) -> dict[str, Any]:
        status = {
            "branch": "unknown",
            "commit": "unknown",
            "staged_count": None,
            "unstaged_count": None,
            "untracked_count": None,
            "clean": None,
            "working_tree_status": "unverified",
            "workspace": str(self.workspace),
            "shell_access": "disabled; repository status is read-only",
            "status_source": "git-metadata-only",
        }
        git_dir = self.workspace / ".git"
        if not git_dir.is_dir() or git_dir.is_symlink():
            return status

        head_path = git_dir / "HEAD"
        if not head_path.is_file() or head_path.is_symlink():
            return status
        try:
            head = self._read_bounded(head_path).strip()
        except (OSError, UnicodeDecodeError, ValueError):
            return status
        if not head:
            return status

        if head.startswith("ref: "):
            ref = head.removeprefix("ref: ").strip()
            status["branch"] = ref.split("/", maxsplit=2)[-1] or "unknown"
            ref_path = git_dir / ref
            if ref_path.is_file() and not ref_path.is_symlink():
                try:
                    status["commit"] = self._read_bounded(ref_path).strip() or "unknown"
                except (OSError, UnicodeDecodeError, ValueError):
                    pass
            return status

        status["branch"] = "detached"
        status["commit"] = head
        return status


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
        authorization_context_provider: AuthorizationContextProvider | None = None,
    ) -> None:
        self.workspace = Path(workspace).expanduser().resolve(strict=True)
        if not self.workspace.is_dir():
            raise ValueError("Configured workspace must be an existing directory")
        self.mode = mode
        self.authority = authority or self._build_default_authority()
        self.workspace_executor = workspace_executor or WorkspaceExecutor(self.workspace)
        self.audit_recorder = audit_recorder or AuditRecorder(self.authority.ledger)
        self.authorization_context_provider = authorization_context_provider

    @staticmethod
    def _build_default_authority() -> SovereignAuthority:
        authority = SovereignAuthority(
            owner_id=os.environ.get("SG_MCP_OWNER_ID", "user:mcp")
        )
        authority.initialize()
        return authority

    def tools(self) -> list[dict[str, Any]]:
        return [
            self._tool(
                "sovereignty_status",
                "Report local server security boundaries.",
                {},
            ),
            self._tool(
                "workspace_list",
                "List non-hidden, non-sensitive files in the local workspace.",
                {
                    "path": {
                        "type": "string",
                        "description": "Optional relative directory.",
                    }
                },
            ),
            self._tool(
                "workspace_read",
                "Read a bounded UTF-8 text file from the local workspace.",
                {
                    "path": {
                        "type": "string",
                        "description": "Required relative file path.",
                    }
                },
                required=["path"],
            ),
            self._tool(
                "workspace_analyze",
                "Produce read-only syntax and whitespace diagnostics for a workspace file.",
                {
                    "path": {
                        "type": "string",
                        "description": "Required relative file path.",
                    }
                },
                required=["path"],
            ),
            self._tool(
                "workspace_repo_status",
                "Report bounded repository metadata without exposing shell access.",
                {},
            ),
        ]

    @staticmethod
    def _tool(
        name: str,
        description: str,
        properties: dict[str, Any],
        required: list[str] | None = None,
    ) -> dict[str, Any]:
        schema: dict[str, Any] = {
            "type": "object",
            "properties": properties,
            "additionalProperties": False,
        }
        if required:
            schema["required"] = required
        return {
            "name": name,
            "description": description,
            "inputSchema": schema,
        }

    def call_tool(self, request_id: Any, params: dict[str, Any]) -> MCPCallResult:
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or not isinstance(arguments, dict):
            raise ValueError("Tool name and arguments must be valid")
        allowed_arguments = self._TOOL_ARGUMENTS.get(name)
        if allowed_arguments is None:
            raise ValueError(f"Unknown tool: {name}")
        if set(arguments) - allowed_arguments:
            raise ValueError("Unsupported tool arguments")

        if name == "sovereignty_status":
            return MCPCallResult(
                {
                    "mode": self.mode,
                    "workspace": str(self.workspace),
                    "network": "disabled by this MCP server",
                    "credentials": "not accepted, stored, or transmitted",
                    "authorization_context": (
                        "configured"
                        if self.authorization_context_provider is not None
                        else "not configured; protected tools deny"
                    ),
                }
            )

        operation = self._WORKSPACE_OPERATIONS[name]
        resource_id = self._resource_id(name, arguments)
        context: TrustedAuthorizationContext | None = None
        context_error: str | None = None
        if self.authorization_context_provider is not None:
            try:
                supplied_context = self.authorization_context_provider(
                    operation, resource_id
                )
                if isinstance(supplied_context, TrustedAuthorizationContext):
                    context = supplied_context
                else:
                    context_error = "Authorization context provider returned an invalid type"
            except Exception:
                context_error = "Trusted authorization context is unavailable"

        if context is None:
            context = TrustedAuthorizationContext(
                identity=None,
                capability=None,
                parent_capability=None,
            )

        identity = context.identity
        request = OperationRequest(
            operation=operation,
            identity=identity,
            capability=context.capability,
            parent_capability=context.parent_capability,
            requester_id=identity.identity_id if identity is not None else "",
            resource_id=resource_id,
            metadata={"tool_name": name},
        )
        decision = self.authority.authorize_operation(request)
        if not decision.allowed:
            denial = self._decision_payload(
                request_id=request_id,
                request=request,
                decision=decision,
                result="denied",
                failure_reason=context_error or decision.reason,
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
                request_id=request_id,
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
                request_id=request_id,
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

    @staticmethod
    def _decision_payload(
        *,
        request_id: Any,
        request: OperationRequest,
        decision: Any,
        result: str,
        failure_reason: str | None = None,
    ) -> dict[str, Any]:
        identity_id = (
            request.identity.identity_id if request.identity is not None else None
        )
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
