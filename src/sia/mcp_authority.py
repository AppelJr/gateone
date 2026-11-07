from __future__ import annotations

import ast
import json
import os
import re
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
MAX_GIT_METADATA_BYTES = 16_384

SENSITIVE_SUFFIXES = frozenset(
    {".env", ".key", ".pem", ".p12", ".pfx", ".token"}
)
SENSITIVE_NAMES = frozenset(
    {"credentials", "secrets", "id_rsa", "id_ed25519"}
)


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
        self.workspace = Path(workspace).resolve(strict=True)
        if not self.workspace.is_dir():
            raise ValueError("Workspace must be an existing directory")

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

        raw_path = Path(relative_path)
        if raw_path.is_absolute() or ".." in raw_path.parts:
            raise ValueError("Path must remain within the configured workspace")

        candidate = self.workspace / raw_path

        # Refuse symlinks in every existing path component. This prevents
        # ordinary symlink traversal into or out of the workspace.
        current = self.workspace
        for part in raw_path.parts:
            if part in {"", "."}:
                continue
            current = current / part
            try:
                if stat.S_ISLNK(current.lstat().st_mode):
                    raise ValueError("Symbolic links cannot be accessed")
            except FileNotFoundError:
                # The eventual file/directory check reports missing paths.
                pass

        resolved = candidate.resolve(strict=False)
        try:
            resolved.relative_to(self.workspace)
        except ValueError as error:
            raise ValueError(
                "Path must remain within the configured workspace"
            ) from error

        if self._is_restricted(resolved):
            raise ValueError("Hidden and sensitive files cannot be accessed")

        return resolved

    def _is_restricted(self, path: Path) -> bool:
        try:
            relative = path.relative_to(self.workspace)
        except ValueError:
            return True

        if any(part.startswith(".") for part in relative.parts):
            return True

        if path.name.lower() in SENSITIVE_NAMES:
            return True

        return path.suffix.lower() in SENSITIVE_SUFFIXES

    def _read_text_file(self, file_path: Path) -> str:
        if not file_path.is_file():
            raise ValueError("Path is not a file")

        # Read at most one byte over the limit so a file that grows after
        # inspection cannot cause an unbounded read.
        with file_path.open("rb") as stream:
            data = stream.read(MAX_FILE_BYTES + 1)

        if len(data) > MAX_FILE_BYTES:
            raise ValueError(f"File exceeds {MAX_FILE_BYTES} byte read limit")

        return data.decode("utf-8")

    def _list_workspace(self, relative_path: Any) -> dict[str, Any]:
        if relative_path == "":
            directory = self.workspace
        else:
            directory = self._resolve_workspace_path(relative_path)

        if not directory.is_dir():
            raise ValueError("Path is not a directory")

        files: list[str] = []
        truncated = False

        # Do not follow symlink directories. Prune hidden and restricted
        # directories before descending into them.
        for root, directories, filenames in os.walk(
            directory,
            topdown=True,
            followlinks=False,
        ):
            root_path = Path(root)

            directories[:] = sorted(
                name
                for name in directories
                if not name.startswith(".")
                and not (root_path / name).is_symlink()
                and not self._is_restricted(root_path / name)
            )

            for filename in sorted(filenames):
                item = root_path / filename

                if item.is_symlink() or self._is_restricted(item):
                    continue

                try:
                    resolved = item.resolve(strict=True)
                    relative = resolved.relative_to(self.workspace)
                except (OSError, ValueError):
                    continue

                if not resolved.is_file():
                    continue

                files.append(relative.as_posix())

                if len(files) > MAX_LIST_RESULTS:
                    truncated = True
                    break

            if truncated:
                break

        return {
            "files": sorted(files[:MAX_LIST_RESULTS]),
            "truncated": truncated,
        }

    def _read_workspace(self, relative_path: Any) -> dict[str, str]:
        file_path = self._resolve_workspace_path(relative_path)
        content = self._read_text_file(file_path)
        return {
            "path": file_path.relative_to(self.workspace).as_posix(),
            "content": content,
        }

    def _analyze_workspace(self, relative_path: Any) -> dict[str, Any]:
        file_path = self._resolve_workspace_path(relative_path)
        content = self._read_text_file(file_path)

        diagnostics: list[dict[str, Any]] = [
            {"rule": "trailing-whitespace", "line": line_number}
            for line_number, line in enumerate(content.splitlines(), start=1)
            if line.rstrip() != line
        ]

        if file_path.suffix.lower() == ".py":
            try:
                ast.parse(content, filename=file_path.name)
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
            "path": file_path.relative_to(self.workspace).as_posix(),
            "diagnostics": diagnostics,
            "writeAccess": (
                "disabled; review and apply fixes explicitly in the agent branch"
            ),
        }

    def _read_bounded_metadata(self, path: Path) -> str | None:
        try:
            if path.is_symlink() or not path.is_file():
                return None
            with path.open("rb") as stream:
                data = stream.read(MAX_GIT_METADATA_BYTES + 1)
            if len(data) > MAX_GIT_METADATA_BYTES:
                return None
            return data.decode("utf-8").strip()
        except (OSError, UnicodeDecodeError):
            return None

    def _repo_status(self) -> dict[str, Any]:
        # This executor reads Git's HEAD only; it does not calculate index or
        # working-tree changes. Do not report a repository as clean when those
        # states have not been checked.
        status: dict[str, Any] = {
            "branch": "unknown",
            "commit": "unknown",
            "staged_count": None,
            "unstaged_count": None,
            "untracked_count": None,
            "clean": None,
            "workspace": ".",
            "shell_access": "disabled; repository status is read-only",
            "status_source": "HEAD-only; index and working tree not inspected",
        }

        git_dir = self.workspace / ".git"

        # A .git file is commonly used by linked worktrees. Resolving its
        # target would access metadata outside the workspace, so report an
        # unknown status rather than following it.
        if git_dir.is_file():
            status["status_source"] = (
                "unsupported .git file; index and working tree not inspected"
            )
            return status

        if not git_dir.is_dir() or git_dir.is_symlink():
            return status

        head_path = git_dir / "HEAD"
        head = self._read_bounded_metadata(head_path)
        if not head:
            return status

        if head.startswith("ref: "):
            ref = head[5:].strip()

            # Accept only ordinary refs beneath .git; reject traversal and
            # symlinks before reading the ref.
            ref_path = Path(ref)
            if ref_path.is_absolute() or ".." in ref_path.parts:
                return status

            target = git_dir / ref_path
            try:
                target.resolve(strict=False).relative_to(git_dir.resolve())
            except ValueError:
                return status

            current = git_dir
            for part in ref_path.parts:
                current = current / part
                try:
                    if current.is_symlink():
                        return status
                except OSError:
                    return status

            branch = ref.removeprefix("refs/heads/")
            if branch and not branch.startswith("refs/"):
                status["branch"] = branch

            commit = self._read_bounded_metadata(target)
            if commit and re.fullmatch(r"[0-9a-fA-F]{40,64}", commit):
                status["commit"] = commit

            return status

        if re.fullmatch(r"[0-9a-fA-F]{40,64}", head):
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
        identity_resolver: (
            Callable[[dict[str, Any]], IdentityContext | None] | None
        ) = None,
        capability_resolver: (
            Callable[[dict[str, Any]], CapabilityRecord | None] | None
        ) = None,
        parent_capability_resolver: (
            Callable[[dict[str, Any]], CapabilityRecord | None] | None
        ) = None,
    ) -> None:
        self.workspace = Path(workspace).resolve(strict=True)
        if not self.workspace.is_dir():
            raise ValueError("Workspace must be an existing directory")

        self.mode = mode
        self.authority = authority or self._build_default_authority()
        self.workspace_executor = workspace_executor or WorkspaceExecutor(
            self.workspace
        )
        self.audit_recorder = audit_recorder or AuditRecorder(
            self.authority.ledger
        )

        # Resolvers are trusted host-side dependencies. JSON-RPC fields are
        # untrusted claims and are never promoted directly into authority.
        self.identity_resolver = identity_resolver
        self.capability_resolver = capability_resolver
        self.parent_capability_resolver = parent_capability_resolver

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
                "Report security boundaries of this MCP server.",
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
                "Produce read-only syntax and whitespace diagnostics.",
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
                "Read Git HEAD metadata without invoking a shell.",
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
        if not isinstance(params, dict):
            raise ValueError("Tool parameters must be an object")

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
                    "workspace": ".",
                    "network": "not used by these workspace tools",
                    "credentials": "not accepted as tool arguments",
                }
            )

        identity = self._coerce_identity(
            self.identity_resolver(params)
            if self.identity_resolver is not None
            else None
        )
        capability = self._coerce_capability(
            self.capability_resolver(params)
            if self.capability_resolver is not None
            else None
        )
        parent_capability = self._coerce_capability(
            self.parent_capability_resolver(params)
            if self.parent_capability_resolver is not None
            else None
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
                "resource_id": self._resource_id(name, arguments),
            },
        )

        decision = self.authority.authorize_operation(request)

        if not decision.allowed:
            denial = self._decision_payload(
                request_id=request_id,
                request=request,
                decision=decision,
                result="denied",
                failure_reason=decision.reason,
            )
            try:
                self._record_operation(request, denial)
            except Exception:
                return MCPCallResult(
                    {
                        "request_id": request_id,
                        "decision": "AUDIT_FAILURE",
                        "result": "denied",
                        "failure_reason": "Denial could not be recorded",
                    },
                    is_error=True,
                )
            return MCPCallResult(denial, is_error=True)

        # Write-ahead admission evidence: do not execute unless authorization
        # has been durably recorded.
        admission = self._decision_payload(
            request_id=request_id,
            request=request,
            decision=decision,
            result="admitted",
        )
        try:
            self._record_operation(request, admission)
        except Exception:
            return MCPCallResult(
                {
                    "request_id": request_id,
                    "decision": "AUDIT_FAILURE",
                    "result": "denied",
                    "failure_reason": (
                        "Required admission evidence could not be committed"
                    ),
                },
                is_error=True,
            )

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
            try:
                self._record_operation(request, failure)
            except Exception:
                failure["audit_error"] = "Operation failure could not be recorded"
            return MCPCallResult(failure, is_error=True)
        except Exception:
            # Avoid returning unexpected exception details to the MCP caller.
            failure = self._decision_payload(
                request_id=request_id,
                request=request,
                decision=decision,
                result="error",
                failure_reason="Internal workspace operation error",
            )
            try:
                self._record_operation(request, failure)
            except Exception:
                failure["audit_error"] = "Operation failure could not be recorded"
            return MCPCallResult(failure, is_error=True)

        success = self._decision_payload(
            request_id=request_id,
            request=request,
            decision=decision,
            result="success",
        )

        try:
            self._record_operation(request, success)
        except Exception:
            # The read already happened; report that completion evidence failed
            # rather than implying that the operation did not execute.
            return MCPCallResult(
                {
                    "request_id": request_id,
                    "decision": decision.reason_code,
                    "result": "executed_audit_failure",
                    "failure_reason": (
                        "The read-only operation executed, but completion "
                        "evidence could not be committed"
                    ),
                },
                is_error=True,
            )

        return MCPCallResult(payload)

    def _record_operation(
        self,
        request: OperationRequest,
        payload: dict[str, Any],
    ) -> None:
        self.audit_recorder.record_mcp_operation(
            actor_id=request.requester_id or "anonymous",
            event_type="mcp.operation",
            payload=payload,
        )

    @staticmethod
    def _resource_id(tool_name: str, arguments: dict[str, Any]) -> str:
        if tool_name == "workspace_repo_status":
            return "."

        path = arguments.get("path", ".")
        if not isinstance(path, str):
            return "<invalid-path>"

        # Keep audit metadata bounded.
        return path[:512] or "."

    @staticmethod
    def _coerce_identity(
        raw_identity: Any | None,
    ) -> IdentityContext | None:
        if raw_identity is None or isinstance(raw_identity, IdentityContext):
            return raw_identity
        raise ValueError(
            "Identity context must come from a trusted host-side resolver"
        )

    @staticmethod
    def _coerce_capability(
        raw_capability: Any | None,
    ) -> CapabilityRecord | None:
        if raw_capability is None or isinstance(raw_capability, CapabilityRecord):
            return raw_capability
        raise ValueError(
            "Capability must come from a trusted host-side resolver"
        )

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
            request.identity.identity_id
            if request.identity is not None
            else None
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
