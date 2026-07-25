"""Adversarial tests for the execution limits.

These run on the host without a container, so they verify the process-level
controls only. Container-level guarantees (no network, privilege drop) are
covered by tests/security/test_container.py.

max_processes is deliberately high here: RLIMIT_NPROC counts every process
owned by the *uid* system-wide, and on a developer machine the test user
already owns many. See the note in limits.py.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from sandbox_mcp.config import ExecLimits
from sandbox_mcp.limits import ExecResult, run_sandboxed, scrub_env

HOST_LIMITS = ExecLimits(
    wall_seconds=5,
    cpu_seconds=2,
    memory_mb=256,
    max_processes=4096,
    max_file_mb=4,
    max_output_bytes=2048,
)


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    return tmp_path


def sh(command: str, workspace: Path, limits: ExecLimits = HOST_LIMITS) -> ExecResult:
    return run_sandboxed(["/bin/sh", "-c", command], cwd=workspace, limits=limits)


class TestRunawayProcesses:
    def test_busy_loop_killed_by_cpu_cap(self, workspace: Path) -> None:
        started = time.monotonic()
        result = sh("while :; do :; done", workspace)
        elapsed = time.monotonic() - started
        assert result.killed
        # Must die on the CPU cap, well before the wall cap would notice.
        assert elapsed < HOST_LIMITS.wall_seconds
        assert elapsed == pytest.approx(HOST_LIMITS.cpu_seconds, abs=1.5)

    def test_sleeping_process_killed_by_wall_cap(self, workspace: Path) -> None:
        # A CPU cap alone would never fire here: the process burns no CPU.
        started = time.monotonic()
        result = sh("sleep 60", workspace)
        assert result.timed_out
        assert time.monotonic() - started == pytest.approx(HOST_LIMITS.wall_seconds, abs=2.0)

    def test_background_child_dies_with_the_group(self, workspace: Path) -> None:
        # Killing only the shell would orphan the child and leak it.
        marker = workspace / "still_alive"
        result = sh(f"(sleep 30; touch {marker}) & sleep 60", workspace)
        assert result.timed_out
        time.sleep(1.0)
        assert not marker.exists()

    def test_survivors_of_a_clean_exit_are_reaped(self, workspace: Path) -> None:
        # Regression: a command can exit 0 while leaving detached children
        # running (a fork bomb backgrounds itself and returns immediately).
        # Those survivors used to keep consuming the exec user's process
        # budget until the container restarted.
        marker = workspace / "survivor_ran"
        result = sh(f"(sleep 4; touch {marker}) & echo done", workspace)
        assert result.exit_code == 0
        assert "done" in result.stdout
        time.sleep(6.0)
        assert not marker.exists()

    def test_memory_hog_is_stopped(self, workspace: Path) -> None:
        tight = HOST_LIMITS.model_copy(update={"memory_mb": 64})
        result = run_sandboxed(
            ["/bin/sh", "-c", 'python3 -c "b = bytearray(512 * 1024 * 1024)"'],
            cwd=workspace,
            limits=tight,
        )
        assert result.exit_code != 0
        assert not result.timed_out


class TestOutputBounding:
    def test_flood_is_truncated(self, workspace: Path) -> None:
        result = sh("yes ABCDEFGH | head -c 5000000", workspace)
        assert result.stdout_truncated
        assert len(result.stdout) < HOST_LIMITS.max_output_bytes + 100

    def test_stderr_is_bounded_too(self, workspace: Path) -> None:
        result = sh("yes ERRORTEXT | head -c 5000000 >&2", workspace)
        assert result.stderr_truncated

    def test_normal_output_is_not_truncated(self, workspace: Path) -> None:
        result = sh("echo hello", workspace)
        assert result.stdout.strip() == "hello"
        assert not result.stdout_truncated
        assert result.exit_code == 0

    def test_truncation_keeps_both_ends(self, workspace: Path) -> None:
        # A command that fails after a lot of output puts its traceback last,
        # so head-only truncation discards exactly what is worth reading.
        result = sh("echo FIRSTLINE; yes PADDING | head -c 2000000; echo LASTLINE", workspace)
        assert result.stdout_truncated
        assert "FIRSTLINE" in result.stdout
        assert "LASTLINE" in result.stdout
        assert "bytes omitted" in result.stdout


class TestEnvironmentScrubbing:
    def test_secrets_do_not_reach_the_child(self, workspace: Path) -> None:
        env = {"OPENAI_API_KEY": "sk-secret", "TELEGRAM_BOT_TOKEN": "tok", "LANG": "C.UTF-8"}
        result = run_sandboxed(["/bin/sh", "-c", "env"], cwd=workspace, limits=HOST_LIMITS, env=env)
        assert "sk-secret" not in result.stdout
        assert "OPENAI_API_KEY" not in result.stdout
        assert "TELEGRAM_BOT_TOKEN" not in result.stdout

    def test_path_is_fixed_not_inherited(self) -> None:
        scrubbed = scrub_env({"PATH": "/host/junk:/mnt/c/Windows"})
        assert "/mnt/c" not in scrubbed["PATH"]
        assert scrubbed["PATH"] == "/usr/local/bin:/usr/bin:/bin"

    def test_only_allowlisted_keys_survive(self) -> None:
        scrubbed = scrub_env({"LANG": "C", "TZ": "UTC", "AWS_SECRET_ACCESS_KEY": "x"})
        assert set(scrubbed) <= {"LANG", "TZ", "LC_ALL", "PATH", "HOME"}


class TestExitReporting:
    def test_exit_code_is_preserved(self, workspace: Path) -> None:
        assert sh("exit 42", workspace).exit_code == 42

    def test_duration_is_recorded(self, workspace: Path) -> None:
        assert sh("echo x", workspace).duration_seconds >= 0.0
