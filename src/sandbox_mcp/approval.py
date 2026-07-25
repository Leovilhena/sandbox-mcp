"""Approval providers.

The executor runs with no network, so approval cannot be an outbound call.
`file_queue` moves the decision over a bind-mounted directory instead, which
keeps every transport (chat bot, TUI, web UI) outside this project. Every
provider denies on timeout or error — an approval that cannot be obtained is
never an approval.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import httpx

from sandbox_mcp.audit import AuditLog, Event
from sandbox_mcp.config import ApprovalPolicy, ApprovalProviderName

_POLL_INTERVAL_SECONDS: Final = 0.25


@dataclass(frozen=True, slots=True)
class ApprovalRequest:
    tool: str
    summary: str
    detail: str
    request_id: str = ""

    def with_id(self) -> ApprovalRequest:
        return (
            self
            if self.request_id
            else ApprovalRequest(
                tool=self.tool,
                summary=self.summary,
                detail=self.detail,
                request_id=uuid.uuid4().hex,
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "tool": self.tool,
            "summary": self.summary,
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class Decision:
    approved: bool
    reason: str


DENIED_TIMEOUT: Final = Decision(False, "no decision before timeout")


class ApprovalProvider(ABC):
    @abstractmethod
    async def request(self, req: ApprovalRequest, timeout_seconds: int) -> Decision: ...


class DenyAll(ApprovalProvider):
    async def request(self, req: ApprovalRequest, timeout_seconds: int) -> Decision:  # noqa: ARG002
        return Decision(False, "approval provider is deny_all")


class AutoApprove(ApprovalProvider):
    """Only for tools not listed in approval.required_for."""

    async def request(self, req: ApprovalRequest, timeout_seconds: int) -> Decision:  # noqa: ARG002
        return Decision(True, "approval not required for this tool")


class FileQueue(ApprovalProvider):
    """Writes pending/<id>.json and waits for decisions/<id>.json to appear."""

    def __init__(self, queue_dir: Path) -> None:
        self._pending = queue_dir / "pending"
        self._decisions = queue_dir / "decisions"

    async def request(self, req: ApprovalRequest, timeout_seconds: int) -> Decision:
        req = req.with_id()
        pending_file = self._pending / f"{req.request_id}.json"
        decision_file = self._decisions / f"{req.request_id}.json"
        try:
            self._pending.mkdir(parents=True, exist_ok=True)
            self._decisions.mkdir(parents=True, exist_ok=True)
            pending_file.write_text(json.dumps(req.to_dict()), encoding="utf-8")
        except OSError as exc:
            return Decision(False, f"approval queue unwritable: {exc}")

        try:
            return await asyncio.wait_for(
                self._await_decision(decision_file), timeout=timeout_seconds
            )
        except TimeoutError:
            return DENIED_TIMEOUT
        finally:
            pending_file.unlink(missing_ok=True)

    async def _await_decision(self, decision_file: Path) -> Decision:
        while True:
            if decision_file.exists():
                return self._read(decision_file)
            await asyncio.sleep(_POLL_INTERVAL_SECONDS)

    @staticmethod
    def _read(path: Path) -> Decision:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return Decision(False, f"unreadable decision file: {exc}")
        finally:
            path.unlink(missing_ok=True)
        if not isinstance(data, dict):
            return Decision(False, "decision file must contain an object")
        return Decision(bool(data.get("approved", False)), str(data.get("reason", "")))


class CommandProvider(ApprovalProvider):
    """Runs a configured command; exit status 0 approves."""

    def __init__(self, command: list[str]) -> None:
        self._command = command

    async def request(self, req: ApprovalRequest, timeout_seconds: int) -> Decision:
        req = req.with_id()
        try:
            proc = await asyncio.create_subprocess_exec(
                *self._command,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            await asyncio.wait_for(
                proc.communicate(json.dumps(req.to_dict()).encode()),
                timeout=timeout_seconds,
            )
        except TimeoutError:
            proc.kill()
            return DENIED_TIMEOUT
        except OSError as exc:
            return Decision(False, f"approval command failed: {exc}")
        approved = proc.returncode == 0
        return Decision(approved, "approval command exit status")


class WebhookProvider(ApprovalProvider):
    """Requires network; unusable from the executor by design."""

    def __init__(self, url: str) -> None:
        self._url = url

    async def request(self, req: ApprovalRequest, timeout_seconds: int) -> Decision:
        req = req.with_id()
        try:
            async with httpx.AsyncClient(timeout=timeout_seconds) as client:
                response = await client.post(self._url, json=req.to_dict())
                response.raise_for_status()
                data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            return Decision(False, f"approval webhook failed: {exc}")
        if not isinstance(data, dict):
            return Decision(False, "approval webhook returned a non-object")
        return Decision(bool(data.get("approved", False)), str(data.get("reason", "")))


_PROVIDERS: Final[dict[ApprovalProviderName, Callable[[ApprovalPolicy], ApprovalProvider]]] = {
    ApprovalProviderName.DENY_ALL: lambda _p: DenyAll(),
    ApprovalProviderName.FILE_QUEUE: lambda p: FileQueue(p.queue_dir),
    ApprovalProviderName.COMMAND: lambda p: CommandProvider(p.command),
    ApprovalProviderName.WEBHOOK: lambda p: WebhookProvider(p.webhook_url or ""),
}


def build_provider(policy: ApprovalPolicy) -> ApprovalProvider:
    return _PROVIDERS[policy.provider](policy)


class ApprovalGate:
    """Applies approval.required_for, so callers never decide what needs a gate."""

    def __init__(self, policy: ApprovalPolicy, audit: AuditLog | None = None) -> None:
        self._policy = policy
        self._provider = build_provider(policy)
        self._auto = AutoApprove()
        # Optional so the gate stays unit-testable without an audit log.
        self._audit = audit

    def requires_approval(self, tool: str) -> bool:
        return tool in self._policy.required_for

    async def check(self, req: ApprovalRequest) -> Decision:
        if not self.requires_approval(req.tool):
            return await self._auto.request(req, self._policy.timeout_seconds)
        if self._audit is not None:
            self._audit.write(Event.APPROVAL_REQUESTED, tool=req.tool, detail=req.detail)
        decision = await self._provider.request(req, self._policy.timeout_seconds)
        if self._audit is not None and not decision.approved:
            self._audit.write(Event.APPROVAL_DENIED, tool=req.tool, reason=decision.reason)
        return decision
