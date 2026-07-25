from pathlib import Path

import pytest

from sandbox_mcp.config import (
    ApprovalPolicy,
    ApprovalProviderName,
    ExecLimits,
    FetchPolicy,
    Language,
    PolicyError,
    load_exec_policy,
    policy_path_from_env,
)

MINIMAL_EXEC = """
languages:
  python:
    bin: /usr/bin/python3
    args: ["-I", "{script}"]
"""


def write(tmp_path: Path, text: str, name: str = "p.yaml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


class TestFailClosed:
    def test_missing_file_is_an_error(self, tmp_path: Path) -> None:
        with pytest.raises(PolicyError, match="cannot read"):
            load_exec_policy(tmp_path / "nope.yaml")

    def test_invalid_yaml_is_an_error(self, tmp_path: Path) -> None:
        with pytest.raises(PolicyError, match="not valid YAML"):
            load_exec_policy(write(tmp_path, "languages: [unclosed"))

    def test_non_mapping_is_an_error(self, tmp_path: Path) -> None:
        with pytest.raises(PolicyError, match="mapping"):
            load_exec_policy(write(tmp_path, "- a\n- b"))

    def test_unknown_key_is_rejected(self, tmp_path: Path) -> None:
        # A typo must not silently leave a control at its default.
        with pytest.raises(PolicyError):
            load_exec_policy(write(tmp_path, MINIMAL_EXEC + "\nshel:\n  enabled: true\n"))

    def test_policy_granting_nothing_is_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(PolicyError, match="no capability"):
            load_exec_policy(write(tmp_path, "shell:\n  enabled: false\n"))

    def test_unset_env_var_refuses(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("POLICY_PATH", raising=False)
        with pytest.raises(PolicyError, match="refusing to start"):
            policy_path_from_env()


class TestDefaultsAreNarrow:
    def test_shell_is_disabled_by_default(self, tmp_path: Path) -> None:
        assert load_exec_policy(write(tmp_path, MINIMAL_EXEC)).shell.enabled is False

    def test_approval_defaults_to_deny_all(self, tmp_path: Path) -> None:
        policy = load_exec_policy(write(tmp_path, MINIMAL_EXEC))
        assert policy.approval.provider is ApprovalProviderName.DENY_ALL

    def test_exec_user_is_not_root_by_default(self, tmp_path: Path) -> None:
        policy = load_exec_policy(write(tmp_path, MINIMAL_EXEC))
        assert policy.run_as_uid != 0
        assert policy.run_as_gid != 0

    def test_root_exec_user_is_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(PolicyError):
            load_exec_policy(write(tmp_path, MINIMAL_EXEC + "\nrun_as_uid: 0\n"))


class TestLimitCoherence:
    def test_cpu_cap_above_wall_cap_is_rejected(self) -> None:
        # Such a CPU cap could never fire, silently removing the busy-loop control.
        with pytest.raises(ValueError, match="cpu_seconds"):
            ExecLimits(wall_seconds=5, cpu_seconds=10)

    @pytest.mark.parametrize(
        ("field", "value"),
        [("wall_seconds", 0), ("memory_mb", 1), ("max_processes", 0), ("max_output_bytes", 10)],
    )
    def test_absurd_limits_rejected(self, field: str, value: int) -> None:
        with pytest.raises(ValueError, match=field):
            ExecLimits(**{field: value})


class TestLanguage:
    def test_args_without_placeholder_rejected(self) -> None:
        with pytest.raises(ValueError, match="script"):
            Language(bin=Path("/usr/bin/python3"), args=["-c"])

    def test_build_argv_substitutes_script(self) -> None:
        lang = Language(bin=Path("/usr/bin/python3"), args=["-I", "{script}"])
        assert lang.build_argv(Path("/w/s.py")) == ["/usr/bin/python3", "-I", "/w/s.py"]


class TestApprovalPolicy:
    def test_command_provider_requires_command(self) -> None:
        with pytest.raises(ValueError, match=r"approval\.command"):
            ApprovalPolicy(provider=ApprovalProviderName.COMMAND)

    def test_webhook_provider_requires_url(self) -> None:
        with pytest.raises(ValueError, match="webhook_url"):
            ApprovalPolicy(provider=ApprovalProviderName.WEBHOOK)


class TestFetchPolicy:
    def test_empty_allowlist_is_rejected(self) -> None:
        # An empty allowlist must never read as "allow everything".
        with pytest.raises(ValueError, match="non-empty"):
            FetchPolicy()

    def test_non_http_scheme_rejected(self) -> None:
        with pytest.raises(ValueError, match="scheme"):
            FetchPolicy(allow=["example.com"], schemes=frozenset({"file"}))

    def test_endpoint_resolves_from_named_env_var(self) -> None:
        policy = FetchPolicy(allow=["example.com"])
        review = policy.injection_review
        assert review.resolve_endpoint({review.endpoint_env: "http://h:1"}) == "http://h:1"
        assert review.resolve_endpoint({}) is None
