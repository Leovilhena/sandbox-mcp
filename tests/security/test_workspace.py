"""The workspace must confine every caller-supplied path."""

from __future__ import annotations

from pathlib import Path

import pytest

from sandbox_mcp.workspace import Workspace, WorkspaceError

QUOTA_BYTES = 4096


@pytest.fixture
def ws(tmp_path: Path) -> Workspace:
    workspace = Workspace(tmp_path / "workspace", QUOTA_BYTES)
    workspace.ensure()
    return workspace


class TestConfinement:
    @pytest.mark.parametrize(
        "escape",
        [
            "../outside.txt",
            "../../etc/passwd",
            "sub/../../outside.txt",
            "/etc/passwd",
            "/tmp/absolute.txt",
        ],
    )
    def test_traversal_is_rejected(self, ws: Workspace, escape: str) -> None:
        with pytest.raises(WorkspaceError, match="escapes the workspace"):
            ws.resolve(escape)

    def test_symlink_out_of_the_workspace_is_rejected(self, ws: Workspace, tmp_path: Path) -> None:
        secret = tmp_path / "secret.txt"
        secret.write_text("classified", encoding="utf-8")
        (ws.root / "link").symlink_to(secret)
        with pytest.raises(WorkspaceError, match="escapes the workspace"):
            ws.read("link", 100)

    def test_writing_to_the_root_itself_is_rejected(self, ws: Workspace) -> None:
        with pytest.raises(WorkspaceError, match="workspace root"):
            ws.write(".", "x")

    def test_nested_paths_are_allowed(self, ws: Workspace) -> None:
        ws.write("a/b/c.txt", "nested")
        assert ws.read("a/b/c.txt", 100) == "nested"


class TestQuota:
    def test_write_beyond_quota_is_rejected(self, ws: Workspace) -> None:
        with pytest.raises(WorkspaceError, match="quota"):
            ws.write("big.txt", "x" * (QUOTA_BYTES + 1))

    def test_cumulative_writes_respect_quota(self, ws: Workspace) -> None:
        ws.write("a.txt", "x" * (QUOTA_BYTES // 2))
        with pytest.raises(WorkspaceError, match="quota"):
            ws.write("b.txt", "x" * QUOTA_BYTES)


class TestBasicOperations:
    def test_listing_reports_relative_paths(self, ws: Workspace) -> None:
        ws.write("x.txt", "1")
        ws.write("d/y.txt", "2")
        assert ws.listing() == ["d/y.txt", "x.txt"]

    def test_reset_clears_everything(self, ws: Workspace) -> None:
        ws.write("x.txt", "1")
        ws.reset()
        assert ws.listing() == []
        assert ws.root.exists()

    def test_reading_a_directory_is_an_error(self, ws: Workspace) -> None:
        ws.write("d/y.txt", "2")
        with pytest.raises(WorkspaceError, match="not a file"):
            ws.read("d", 100)

    def test_read_is_length_capped(self, ws: Workspace) -> None:
        ws.write("x.txt", "abcdefghij")
        assert ws.read("x.txt", 4) == "abcd"


def test_reset_clears_contents_without_removing_the_root(tmp_path: Path) -> None:
    """The root is a tmpfs mountpoint in every documented deployment, so
    rmtree on it fails with EBUSY -- which left files deleted, the caller told
    it failed, and no audit record written."""
    ws = Workspace(tmp_path, 1024 * 1024)
    ws.ensure()
    ws.write("a.txt", "one")
    ws.write("sub/b.txt", "two")
    root_stat_before = tmp_path.stat().st_ino

    ws.reset()

    assert ws.listing() == []
    assert tmp_path.exists()
    # Same inode: the mountpoint itself was never removed and recreated.
    assert tmp_path.stat().st_ino == root_stat_before
