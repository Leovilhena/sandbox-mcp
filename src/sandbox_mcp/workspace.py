"""Workspace path handling.

Every caller-supplied path is resolved and confined to the workspace root;
traversal via `..`, absolute paths, or symlinks pointing outside is rejected
rather than normalised into something surprising.
"""

from __future__ import annotations

import os
import shutil
import stat
from pathlib import Path
from typing import Final

# setgid + rwx for owner and group. The server (container root) stays the
# owner so it can always re-apply the mode, and the exec user gets access via
# the group. Neither needs CAP_DAC_OVERRIDE, and "other" gets nothing. The
# setgid bit makes files created by either side share the group, so the server
# can read back what executed code produced.
_MODE: Final = 0o2770


class WorkspaceError(Exception):
    """Requested path is outside the workspace or otherwise unusable."""


class Workspace:
    def __init__(self, root: Path, max_bytes: int, owner: tuple[int, int] | None = None) -> None:
        self._root = root
        self._max_bytes = max_bytes
        self._owner = owner

    @property
    def root(self) -> Path:
        return self._root

    def ensure(self) -> None:
        """Create the workspace and share it with the exec user's group.

        A tmpfs mounted over this path at runtime resets whatever ownership
        the image set, so this is asserted at startup rather than assumed from
        the image or from mount flags. Needs CAP_CHOWN; failing loudly beats
        running with a workspace one side cannot write to.
        """
        self._root.mkdir(parents=True, exist_ok=True)
        if self._owner is None or os.geteuid() != 0:
            return
        gid = self._owner[1]
        info = self._root.stat()
        if info.st_gid == gid and stat.S_IMODE(info.st_mode) == _MODE:
            return
        try:
            os.chown(self._root, os.geteuid(), gid)
            self._root.chmod(_MODE)
        except PermissionError as exc:
            msg = (
                f"cannot share {self._root} with gid {gid}: {exc}. "
                "Run the container with --cap-add=CHOWN."
            )
            raise WorkspaceError(msg) from exc

    def resolve(self, relative: str) -> Path:
        candidate = (self._root / relative).resolve()
        root = self._root.resolve()
        if candidate != root and root not in candidate.parents:
            msg = f"path escapes the workspace: {relative}"
            raise WorkspaceError(msg)
        return candidate

    def used_bytes(self) -> int:
        return sum(f.stat().st_size for f in self._root.rglob("*") if f.is_file())

    def check_free_space(self, incoming: int) -> None:
        if self.used_bytes() + incoming > self._max_bytes:
            msg = f"workspace quota exceeded ({self._max_bytes} bytes)"
            raise WorkspaceError(msg)

    def write(self, relative: str, content: str) -> Path:
        target = self.resolve(relative)
        if target == self._root.resolve():
            msg = "refusing to write to the workspace root itself"
            raise WorkspaceError(msg)
        encoded = content.encode("utf-8")
        self.check_free_space(len(encoded))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(encoded)
        return target

    def read(self, relative: str, max_chars: int) -> str:
        target = self.resolve(relative)
        if not target.is_file():
            msg = f"not a file: {relative}"
            raise WorkspaceError(msg)
        return target.read_text(encoding="utf-8", errors="replace")[:max_chars]

    def listing(self) -> list[str]:
        """Caller-visible files. Dot-prefixed entries hold sandbox internals."""
        root = self._root.resolve()
        found = []
        for path in self._root.rglob("*"):
            if not path.is_file():
                continue
            relative = path.relative_to(root)
            if not any(part.startswith(".") for part in relative.parts):
                found.append(str(relative))
        return sorted(found)

    def reset(self) -> None:
        """Clear the contents, not the root.

        The workspace root is a tmpfs mountpoint in every documented
        deployment, so removing it fails with EBUSY -- which left the files
        deleted, the caller told it had failed, and no audit record written.
        """
        self.ensure()
        for child in self._root.iterdir():
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child)
            else:
                child.unlink(missing_ok=True)
