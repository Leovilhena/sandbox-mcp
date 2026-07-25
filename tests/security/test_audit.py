"""The audit trail must never silently vanish."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sandbox_mcp.audit import AuditLog, Event


def test_records_are_written_as_jsonl(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.write(Event.FETCHED, url="https://example.test/", chars=10)
    log.write(Event.BLOCKED_NOT_ALLOWLISTED, url="https://evil.test/")

    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert [r["event"] for r in records] == ["fetched", "blocked_not_allowlisted"]
    assert records[0]["url"] == "https://example.test/"


def test_unwritable_path_falls_back_to_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The real-world cause is a uid mismatch on a bind mount; simulated here
    # with a path whose parent does not exist.
    log = AuditLog(tmp_path / "missing" / "audit.jsonl")
    log.write(Event.FETCHED, url="https://example.test/")
    assert "[audit]" in capsys.readouterr().err


def test_preflight_warns_once_at_startup(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert not AuditLog(tmp_path / "missing" / "audit.jsonl").preflight()
    assert "not writable" in capsys.readouterr().err


def test_preflight_leaves_no_blank_line(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    assert log.preflight()
    log.write(Event.FETCHED, url="https://example.test/")
    assert len(path.read_text().splitlines()) == 1


def test_long_fields_are_clipped(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    AuditLog(path).write(Event.ERROR, detail="x" * 10_000)
    record = json.loads(path.read_text())
    assert record["detail"].endswith("...[clipped]")
    assert len(record["detail"]) < 3000
