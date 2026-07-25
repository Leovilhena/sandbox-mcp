"""Skills are durable executable code, so their confinement matters as much
as the workspace's -- and the read-only default is a security property, not a
convenience."""

from __future__ import annotations

from pathlib import Path

import pytest

from sandbox_mcp.config import ExecPolicy, SkillsPolicy
from sandbox_mcp.workspace import Workspace, WorkspaceError

EXEC_BASE: dict[str, object] = {"shell": {"enabled": True}}


def skills_at(path: Path) -> Workspace:
    return Workspace(path, 1024 * 1024)


class TestDefaults:
    def test_skills_are_off_by_default(self) -> None:
        assert not ExecPolicy.model_validate(EXEC_BASE).skills.enabled

    def test_skills_are_read_only_by_default(self) -> None:
        # A persistent, writable store of executable code is somewhere an
        # injection can leave something behind for a later, unrelated call.
        assert not SkillsPolicy(enabled=True).writable

    def test_writable_is_an_explicit_opt_in(self) -> None:
        policy = ExecPolicy.model_validate(
            {**EXEC_BASE, "skills": {"enabled": True, "writable": True}}
        )
        assert policy.skills.writable


class TestConfinement:
    def test_traversal_out_of_the_skills_root_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(WorkspaceError, match="escapes the workspace"):
            skills_at(tmp_path).read("../../etc/passwd", 1000)

    def test_absolute_paths_are_refused(self, tmp_path: Path) -> None:
        with pytest.raises(WorkspaceError, match="escapes the workspace"):
            skills_at(tmp_path).write("/etc/evil", "x")

    def test_symlink_out_of_the_root_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "escape").symlink_to("/etc")
        with pytest.raises(WorkspaceError, match="escapes the workspace"):
            skills_at(tmp_path).read("escape/passwd", 1000)

    def test_quota_is_enforced(self, tmp_path: Path) -> None:
        small = Workspace(tmp_path, 128)
        with pytest.raises(WorkspaceError, match="quota exceeded"):
            small.write("big.py", "x" * 200)


class TestRoundTrip:
    def test_saved_skill_can_be_listed_and_read(self, tmp_path: Path) -> None:
        skills = skills_at(tmp_path)
        skills.write("greet.py", "print('hi')")
        assert skills.listing() == ["greet.py"]
        assert skills.read("greet.py", 1000) == "print('hi')"

    def test_read_only_mount_surfaces_the_error(self, tmp_path: Path) -> None:
        root = tmp_path / "skills"
        root.mkdir()
        root.chmod(0o500)
        try:
            with pytest.raises(PermissionError):
                skills_at(root).write("new.py", "x")
        finally:
            root.chmod(0o700)
