"""Append-only JSONL audit trail.

Written by the server process only; the unprivileged exec user cannot reach
it (see SECURITY.md). Falls back to stderr so a missing mount degrades
visibility rather than silently dropping the record.
"""

from __future__ import annotations

import json
import stat
import sys
import threading
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any


class Event(StrEnum):
    FETCHED = "fetched"
    WITHHELD_SUSPICIOUS = "withheld_suspicious"
    BLOCKED_NOT_ALLOWLISTED = "blocked_not_allowlisted"
    BLOCKED_PRIVATE_ADDRESS = "blocked_private_address"
    RATE_LIMITED = "rate_limited"
    EXECUTED = "executed"
    EXEC_DENIED = "exec_denied"
    EXEC_TIMEOUT = "exec_timeout"
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_GRANTED = "approval_granted"
    APPROVAL_DENIED = "approval_denied"
    WORKSPACE_RESET = "workspace_reset"
    WORKSPACE_WRITE = "workspace_write"
    SKILL_SAVED = "skill_saved"
    ERROR = "error"


_MAX_FIELD_CHARS = 2000


class AuditLog:
    def __init__(self, path: Path | None) -> None:
        self._path = path
        self._lock = threading.Lock()

    def preflight(self) -> bool:
        """Warn at startup if the configured path is unwritable.

        The stderr fallback means an unwritable mount costs no records, but it
        is easy to not notice for weeks -- the usual cause is a uid mismatch
        between the container user and a bind-mounted host directory.
        """
        if self._path is None:
            return True
        self._warn_if_world_readable()
        if self._writable():
            return True
        print(
            f"[audit] WARNING: {self._path} is not writable; falling back to stderr. "
            "Check that the audit mount is owned by the uid this server runs as.",
            file=sys.stderr,
            flush=True,
        )
        return False

    def write(self, event: Event, **fields: Any) -> None:
        record = {
            "ts": datetime.now(UTC).isoformat(),
            "event": str(event),
            **{k: _clip(v) for k, v in fields.items()},
        }
        line = json.dumps(record, ensure_ascii=False, default=str)
        with self._lock:
            if self._path is not None and self._append(line):
                return
            print(f"[audit] {line}", file=sys.stderr, flush=True)

    def _warn_if_world_readable(self) -> None:
        """The mode is the control, and nothing else checks it.

        The log is unwritable to the exec user by ownership, but a
        group/other-readable parent directory lets executed code read what has
        run. The README quick-start used to create this with a default umask.
        """
        parent = self._path.parent  # type: ignore[union-attr]
        try:
            mode = parent.stat().st_mode
        except OSError:
            return
        if mode & 0o077:
            print(
                f"[audit] WARNING: {parent} is mode {stat.S_IMODE(mode):04o}; executed code may be "
                "able to read the audit trail. Use mode 700.",
                file=sys.stderr,
                flush=True,
            )

    def _writable(self) -> bool:
        # Opened for append and closed without writing, so the check leaves no
        # blank line in the trail.
        try:
            with self._path.open("a", encoding="utf-8"):  # type: ignore[union-attr]
                return True
        except OSError:
            return False

    def _append(self, line: str) -> bool:
        try:
            with self._path.open("a", encoding="utf-8") as fh:  # type: ignore[union-attr]
                fh.write(line + "\n")
        except OSError:
            return False
        return True


def _clip(value: Any) -> Any:
    if isinstance(value, str) and len(value) > _MAX_FIELD_CHARS:
        return value[:_MAX_FIELD_CHARS] + "...[clipped]"
    return value
