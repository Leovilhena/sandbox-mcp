"""Bounded subprocess execution.

Every limit here is independent and none is sufficient alone: a CPU-second
cap does not stop a sleeping process, a wall-clock cap does not stop a fork
bomb, and neither bounds output volume. See SECURITY.md.
"""

from __future__ import annotations

import contextlib
import os
import resource
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from sandbox_mcp.config import ExecLimits

_SAFE_ENV_KEYS: Final = frozenset({"LANG", "LC_ALL", "TZ"})
_FIXED_PATH: Final = "/usr/local/bin:/usr/bin:/bin"
_TRUNCATION_NOTE: Final = "\n...[{omitted} bytes omitted]...\n"


@dataclass(frozen=True, slots=True)
class ExecResult:
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    stdout_truncated: bool
    stderr_truncated: bool
    duration_seconds: float

    @property
    def killed(self) -> bool:
        return self.exit_code is not None and self.exit_code < 0


def scrub_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """Allowlist-based environment for the child; secrets never propagate.

    PATH is fixed rather than inherited: an inherited PATH would decide which
    binaries the sandbox can reach based on whatever the server happened to
    start with.
    """
    source = os.environ if base is None else base
    env = {k: v for k, v in source.items() if k in _SAFE_ENV_KEYS}
    env["PATH"] = _FIXED_PATH
    # The child needs a writable HOME that is not the workspace, so dotfiles
    # and caches do not leak into files the caller reads back. In the sandbox
    # container this resolves to a tmpfs.
    env["HOME"] = tempfile.gettempdir()
    return env


def _apply_rlimits(limits: ExecLimits) -> None:
    """Runs in the forked child after privileges are dropped.

    Ordering matters: CPython calls preexec_fn *after* applying user/group,
    so lowering RLIMIT_NPROC here cannot make the setuid itself fail. Keep
    this function allocation-free — it executes between fork and exec.

    RLIMIT_NPROC counts every process owned by the *uid* system-wide, not
    just this process tree. It is a meaningful fork-bomb control only because
    execution happens as a dedicated uid that owns nothing else; run this as
    a shared uid and ordinary commands start failing to fork. The container's
    --pids-limit is the control that does not depend on that assumption.
    """
    mem = limits.memory_mb * 1024 * 1024
    fsize = limits.max_file_mb * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_seconds, limits.cpu_seconds))
    resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
    resource.setrlimit(resource.RLIMIT_FSIZE, (fsize, fsize))
    resource.setrlimit(resource.RLIMIT_NPROC, (limits.max_processes, limits.max_processes))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _read_capped(path: Path, cap: int) -> tuple[str, bool]:
    """Read a capped view of the output, keeping both ends.

    Head-only truncation discards exactly what is usually wanted: a command
    that fails after a lot of output puts its traceback last. Keeping both ends
    costs nothing and preserves the error alongside the context that led to it.
    """
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size <= cap:
                return fh.read().decode("utf-8", "replace"), False
            head = fh.read(cap - cap // 3)
            fh.seek(-(cap // 3), os.SEEK_END)
            tail = fh.read()
    except OSError:
        return "", False
    omitted = size - len(head) - len(tail)
    note = _TRUNCATION_NOTE.format(omitted=omitted)
    return head.decode("utf-8", "replace") + note + tail.decode("utf-8", "replace"), True


def _terminate(proc: subprocess.Popen[bytes], pgid: int, grace: float) -> None:
    """Kill the whole process group; children outlive a bare proc.kill()."""
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, signal.SIGTERM)
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        _reap_group(pgid)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=grace)


def _reap_group(pgid: int) -> None:
    """Sweep the process group unconditionally, including after a clean exit.

    A command can exit 0 while leaving detached children alive -- a fork bomb
    backgrounds itself and returns immediately. Those survivors keep consuming
    the exec user's RLIMIT_NPROC budget, so a single call could otherwise
    degrade the sandbox until the container restarts.

    Signalling another uid's processes needs CAP_KILL. Without it this fails
    silently and the timeout path cannot kill anything either, so the sandbox
    must be run with --cap-add=KILL.
    """
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, signal.SIGKILL)


def run_sandboxed(
    argv: list[str],
    *,
    cwd: Path,
    limits: ExecLimits,
    uid: int | None = None,
    gid: int | None = None,
    env: dict[str, str] | None = None,
) -> ExecResult:
    """Run argv under resource limits, optionally as an unprivileged user.

    Output is captured to temporary files rather than pipes so a runaway
    writer is bounded by RLIMIT_FSIZE instead of buffering into this process.
    """
    child_env = scrub_env(env)
    drop_privileges = uid is not None and os.geteuid() == 0
    started = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="sandbox-io-") as tmp:
        out_path = Path(tmp) / "stdout"
        err_path = Path(tmp) / "stderr"
        with out_path.open("wb") as out_fh, err_path.open("wb") as err_fh:
            # argv is built from the policy's interpreter list and a
            # workspace-confined script path; no shell is involved, so caller
            # input is never re-parsed as a command.
            proc = subprocess.Popen(  # noqa: S603  # nosec B603
                argv,
                cwd=cwd,
                env=child_env,
                stdin=subprocess.DEVNULL,
                stdout=out_fh,
                stderr=err_fh,
                start_new_session=True,
                preexec_fn=lambda: _apply_rlimits(limits),  # noqa: PLW1509
                close_fds=True,
                user=uid if drop_privileges else None,
                group=gid if drop_privileges else None,
                extra_groups=[] if drop_privileges else None,
            )
            # start_new_session makes the child a group leader, so its pgid is
            # its pid. Captured here because the leader may be gone by the time
            # the survivors need sweeping.
            pgid = proc.pid
            timed_out = False
            try:
                proc.wait(timeout=limits.wall_seconds)
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate(proc, pgid, limits.kill_grace_seconds)
            finally:
                _reap_group(pgid)

        stdout, out_trunc = _read_capped(out_path, limits.max_output_bytes)
        stderr, err_trunc = _read_capped(err_path, limits.max_output_bytes)

    return ExecResult(
        exit_code=proc.returncode,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        stdout_truncated=out_trunc,
        stderr_truncated=err_trunc,
        duration_seconds=round(time.monotonic() - started, 3),
    )
