"""The broker decides whether dangerous commands run, so its authorisation
check and its file handling are security-critical, not plumbing."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from sandbox_mcp.approval import ApprovalGate, ApprovalRequest
from sandbox_mcp.config import ApprovalPolicy

_MODULE = Path(__file__).resolve().parents[2] / "contrib" / "approval-broker" / "approval_broker.py"


def _load() -> Any:
    spec = importlib.util.spec_from_file_location("approval_broker", _MODULE)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["approval_broker"] = module
    spec.loader.exec_module(module)
    return module


broker_mod = _load()


class StubAdapter(broker_mod.Adapter):  # type: ignore[misc, name-defined]
    def __init__(self, decision: Any = None) -> None:
        self.decision = decision
        self.seen: list[Any] = []

    def present(self, request: Any) -> Any:
        self.seen.append(request)
        return self.decision


@pytest.fixture
def queue(tmp_path: Path) -> Path:
    (tmp_path / "pending").mkdir()
    (tmp_path / "decisions").mkdir()
    return tmp_path


def write_pending(queue: Path, request_id: str, **overrides: Any) -> Path:
    payload = {
        "request_id": request_id,
        "tool": "run_command",
        "summary": "run a shell command",
        "detail": "rm -rf /tmp/x",
        **overrides,
    }
    path = queue / "pending" / f"{request_id}.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


VALID_ID = "a" * 32


class TestRequestParsing:
    def test_valid_request_is_read(self, queue: Path) -> None:
        request = broker_mod.Request.from_file(write_pending(queue, VALID_ID))
        assert request is not None
        assert request.tool == "run_command"

    @pytest.mark.parametrize(
        "request_id",
        [
            "../../etc/passwd",
            "not-hex-at-all",
            "",
            "a" * 200,
            "abc",
        ],
    )
    def test_malformed_ids_are_dropped(self, queue: Path, request_id: str) -> None:
        # The id becomes a filename; a traversal here would let a hostile
        # queue entry direct a write anywhere the broker can reach.
        path = queue / "pending" / "probe.json"
        path.write_text(json.dumps({"request_id": request_id}), encoding="utf-8")
        assert broker_mod.Request.from_file(path) is None

    def test_corrupt_json_is_dropped(self, queue: Path) -> None:
        path = queue / "pending" / "bad.json"
        path.write_text("{not json", encoding="utf-8")
        assert broker_mod.Request.from_file(path) is None

    def test_detail_is_truncated(self, queue: Path) -> None:
        request = broker_mod.Request.from_file(write_pending(queue, VALID_ID, detail="x" * 99_999))
        assert request is not None
        assert len(request.detail) == broker_mod.DETAIL_LIMIT


class TestDecisionWriting:
    def test_synchronous_decision_is_written(self, queue: Path) -> None:
        adapter = StubAdapter(broker_mod.Decision(True, "ok"))
        write_pending(queue, VALID_ID)
        broker_mod.Broker(queue, adapter)._scan()

        written = json.loads((queue / "decisions" / f"{VALID_ID}.json").read_text())
        assert written == {"approved": True, "reason": "ok"}

    def test_a_request_is_presented_only_once(self, queue: Path) -> None:
        adapter = StubAdapter(None)
        write_pending(queue, VALID_ID)
        broker = broker_mod.Broker(queue, adapter)
        broker._scan()
        broker._scan()
        assert len(adapter.seen) == 1

    def test_decision_file_is_written_atomically(self, queue: Path) -> None:
        # The sandbox polls for this path; a partially written file would be
        # read as an unparseable decision, which denies.
        broker_mod.Broker(queue, StubAdapter())._write(VALID_ID, broker_mod.Decision(True, "ok"))
        assert not list((queue / "decisions").glob("*.tmp"))
        assert json.loads((queue / "decisions" / f"{VALID_ID}.json").read_text())["approved"]

    def test_malformed_id_is_never_written(self, queue: Path) -> None:
        broker_mod.Broker(queue, StubAdapter())._write(
            "../../evil", broker_mod.Decision(True, "ok")
        )
        assert not list((queue / "decisions").rglob("*"))


class TestTelegramAuthorisation:
    def _adapter(self) -> Any:
        return broker_mod.TelegramAdapter("token", "12345")

    def test_callback_from_the_configured_chat_is_honoured(self) -> None:
        adapter = self._adapter()
        adapter._call = lambda *a, **k: {"ok": True}  # noqa: ARG005
        result = adapter._interpret(
            {"id": "1", "data": f"a:{VALID_ID}", "message": {"chat": {"id": 12345}}}
        )
        assert result is not None
        assert result[0] == VALID_ID
        assert result[1].approved

    def test_callback_from_another_chat_is_ignored(self) -> None:
        # Without this check a bot token alone would be enough to approve
        # arbitrary sandbox commands.
        adapter = self._adapter()
        adapter._call = lambda *a, **k: {"ok": True}  # noqa: ARG005
        assert (
            adapter._interpret(
                {"id": "1", "data": f"a:{VALID_ID}", "message": {"chat": {"id": 99999}}}
            )
            is None
        )

    def test_missing_chat_is_ignored(self) -> None:
        adapter = self._adapter()
        adapter._call = lambda *a, **k: {"ok": True}  # noqa: ARG005
        assert adapter._interpret({"id": "1", "data": f"a:{VALID_ID}"}) is None

    @pytest.mark.parametrize("data", ["x:" + VALID_ID, "a:../../evil", "", "a:", "garbage"])
    def test_malformed_callback_data_is_ignored(self, data: str) -> None:
        adapter = self._adapter()
        adapter._call = lambda *a, **k: {"ok": True}  # noqa: ARG005
        assert (
            adapter._interpret({"id": "1", "data": data, "message": {"chat": {"id": 12345}}})
            is None
        )


class TestEndToEnd:
    """The whole point: a gated tool blocks until the broker answers.

    Without this loop closing, `required_for` is a feature that can only ever
    deny -- which is exactly what shipped before the broker existed.
    """

    @staticmethod
    def _gate(queue: Path) -> ApprovalGate:
        return ApprovalGate(
            ApprovalPolicy.model_validate(
                {
                    "provider": "file_queue",
                    "queue_dir": str(queue),
                    "required_for": ["run_command"],
                    "timeout_seconds": 10,
                }
            )
        )

    async def _decide(self, queue: Path, verdict: Any) -> Any:
        broker = broker_mod.Broker(queue, StubAdapter(verdict))

        async def answer() -> None:
            while True:
                await asyncio.sleep(0.05)
                broker._scan()

        task = asyncio.create_task(answer())
        try:
            return await self._gate(queue).check(
                ApprovalRequest(tool="run_command", summary="run a shell command", detail="whoami")
            )
        finally:
            task.cancel()

    async def test_broker_unblocks_a_gated_call(self, queue: Path) -> None:
        decision = await self._decide(queue, broker_mod.Decision(True, "approved"))
        assert decision.approved
        assert decision.reason == "approved"

    async def test_a_denial_from_the_broker_is_honoured(self, queue: Path) -> None:
        decision = await self._decide(queue, broker_mod.Decision(False, "nope"))
        assert not decision.approved
        assert decision.reason == "nope"

    async def test_no_broker_at_all_denies_at_timeout(self, queue: Path) -> None:
        gate = ApprovalGate(
            ApprovalPolicy.model_validate(
                {
                    "provider": "file_queue",
                    "queue_dir": str(queue),
                    "required_for": ["run_command"],
                    "timeout_seconds": 1,
                }
            )
        )
        decision = await gate.check(ApprovalRequest(tool="run_command", summary="s", detail="d"))
        assert not decision.approved
