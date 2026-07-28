"""Policy models and loader.

Policy is trusted input (see SECURITY.md) but is still validated strictly:
a malformed policy must fail startup rather than degrade to permissive
defaults. Every field that widens capability defaults to the narrow value.
"""

from __future__ import annotations

import os
import re
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Literal, Self, TypeVar

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


class PolicyError(Exception):
    """Policy could not be loaded or is invalid."""


# Lives here rather than in apiroutes so policy validation can check a route's
# placeholders at load time without importing the module that renders them.
PLACEHOLDER_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")


class _Strict(BaseModel):
    """Reject unknown keys so a typo cannot silently disable a control."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class ApprovalProviderName(StrEnum):
    DENY_ALL = "deny_all"
    FILE_QUEUE = "file_queue"
    COMMAND = "command"
    WEBHOOK = "webhook"


class ExecLimits(_Strict):
    wall_seconds: Annotated[int, Field(ge=1, le=3600)] = 30
    cpu_seconds: Annotated[int, Field(ge=1, le=3600)] = 20
    memory_mb: Annotated[int, Field(ge=16, le=32768)] = 256
    max_processes: Annotated[int, Field(ge=1, le=4096)] = 64
    max_file_mb: Annotated[int, Field(ge=1, le=4096)] = 10
    # Output goes straight into the caller's context, where it is the single
    # most expensive thing this server can produce -- 200 kB is roughly 50k
    # tokens per call. Keep it small and write bulk results to the workspace
    # instead, where they cost nothing until something reads them back.
    max_output_bytes: Annotated[int, Field(ge=1024, le=50_000_000)] = 8_000
    kill_grace_seconds: Annotated[float, Field(ge=0.0, le=60.0)] = 2.0

    @model_validator(mode="after")
    def _cpu_within_wall(self) -> Self:
        # A CPU cap above the wall cap can never fire, which would silently
        # remove the busy-loop control.
        if self.cpu_seconds > self.wall_seconds:
            msg = "limits.cpu_seconds must not exceed limits.wall_seconds"
            raise ValueError(msg)
        return self


class Language(_Strict):
    bin: Path
    args: list[str] = Field(min_length=1)

    @model_validator(mode="after")
    def _requires_script_placeholder(self) -> Self:
        if not any("{script}" in a for a in self.args):
            msg = "language args must contain a '{script}' placeholder"
            raise ValueError(msg)
        return self

    def build_argv(self, script: Path) -> list[str]:
        return [str(self.bin), *(a.replace("{script}", str(script)) for a in self.args)]


class Workspace(_Strict):
    path: Path = Path("/workspace")
    max_mb: Annotated[int, Field(ge=1, le=10240)] = 64


class SkillsPolicy(_Strict):
    """A durable directory of reusable scripts, mounted into the sandbox.

    Off by default. The workspace is a tmpfs and dies with the container, so
    this is the only place accumulated work survives -- which is exactly why
    ``writable`` defaults to false: a persistent, writable store of executable
    code is a place for an injection to leave something behind for a later,
    unrelated call to pick up.
    """

    enabled: bool = False
    path: Path = Path("/skills")
    writable: bool = False
    max_mb: Annotated[int, Field(ge=1, le=1024)] = 16


class ShellPolicy(_Strict):
    enabled: bool = False
    bin: Path = Path("/bin/sh")


class ApprovalPolicy(_Strict):
    provider: ApprovalProviderName = ApprovalProviderName.DENY_ALL
    required_for: frozenset[str] = frozenset()
    timeout_seconds: Annotated[int, Field(ge=1, le=86400)] = 120
    queue_dir: Path = Path("/approvals")
    command: list[str] = Field(default_factory=list)
    webhook_url: str | None = None

    @model_validator(mode="after")
    def _provider_requirements(self) -> Self:
        if self.provider is ApprovalProviderName.COMMAND and not self.command:
            msg = "approval.command is required when provider is 'command'"
            raise ValueError(msg)
        if self.provider is ApprovalProviderName.WEBHOOK and not self.webhook_url:
            msg = "approval.webhook_url is required when provider is 'webhook'"
            raise ValueError(msg)
        return self


class ExecPolicy(_Strict):
    kind: Literal["exec"] = "exec"
    languages: dict[str, Language] = Field(default_factory=dict)
    shell: ShellPolicy = ShellPolicy()
    limits: ExecLimits = ExecLimits()
    workspace: Workspace = Workspace()
    skills: SkillsPolicy = SkillsPolicy()
    approval: ApprovalPolicy = ApprovalPolicy()
    run_as_uid: Annotated[int, Field(ge=1, le=2**31 - 1)] = 10002
    run_as_gid: Annotated[int, Field(ge=1, le=2**31 - 1)] = 10002

    @model_validator(mode="after")
    def _some_capability(self) -> Self:
        if not self.languages and not self.shell.enabled:
            msg = "exec policy grants no capability: define languages or enable shell"
            raise ValueError(msg)
        return self


class FetchLimits(_Strict):
    timeout_seconds: Annotated[int, Field(ge=1, le=300)] = 15
    max_bytes: Annotated[int, Field(ge=1024, le=100_000_000)] = 2_000_000
    rate_per_minute: Annotated[int, Field(ge=1, le=10000)] = 30
    max_redirects: Annotated[int, Field(ge=0, le=20)] = 5
    max_text_chars: Annotated[int, Field(ge=256, le=1_000_000)] = 20_000


class InjectionReview(_Strict):
    enabled: bool = False
    endpoint_env: str = "OLLAMA_BASE_URL"
    endpoint: str | None = None
    model: str = "gemma3-8k"
    timeout_seconds: Annotated[int, Field(ge=1, le=600)] = 60
    max_review_chars: Annotated[int, Field(ge=256, le=100_000)] = 8_000
    # How long Ollama keeps the reviewer resident after a call. On a machine
    # where the chat model already fills most of the card, a long keep_alive
    # means one web fetch evicts the chat model for that entire window.
    keep_alive: str = "30m"
    fail_closed: bool = True

    def resolve_endpoint(self, env: dict[str, str] | None = None) -> str | None:
        source = os.environ if env is None else env
        return self.endpoint or source.get(self.endpoint_env)


class ApiRoute(_Strict):
    """Rewrite a page URL to the site's JSON API for the same content.

    The rewritten URL is re-validated against the allowlist and SSRF checks
    before anything is requested, so a route can narrow what is fetched but
    never widen it.
    """

    match: str
    when_path: str = "^(?P<path>.*)$"
    url: str
    extract: list[str] = Field(min_length=1)
    on_miss: Literal["fallback", "error"] = "fallback"

    @model_validator(mode="after")
    def _check_pattern_and_placeholders(self) -> Self:
        available = set(self.path_pattern.groupindex) | {"host"}
        unknown = sorted(set(PLACEHOLDER_RE.findall(self.url)) - available)
        if unknown:
            # Caught at load rather than on the first request that happens to
            # take this route.
            msg = (
                f"api route url references unknown placeholder(s): {', '.join(unknown)}; "
                f"available: {', '.join(sorted(available))}"
            )
            raise ValueError(msg)
        return self

    @property
    def path_pattern(self) -> re.Pattern[str]:
        # re caches compiled patterns internally, so this stays cheap without
        # holding a non-serializable object on a frozen model.
        try:
            return re.compile(self.when_path)
        except re.error as exc:
            msg = f"api route when_path is not a valid regex: {exc}"
            raise ValueError(msg) from exc


class FetchPolicy(_Strict):
    kind: Literal["fetch"] = "fetch"
    allow: list[str] = Field(default_factory=list)
    deny: list[str] = Field(default_factory=list)
    schemes: frozenset[str] = frozenset({"https"})
    limits: FetchLimits = FetchLimits()
    injection_review: InjectionReview = InjectionReview()
    api_routes: list[ApiRoute] = Field(default_factory=list)
    # "builtin" is a small stdlib HTML stripper: it drops scripts, styles and
    # site chrome but leaves plenty of page furniture. "trafilatura" is a real
    # content extractor and is markedly better on articles, at the cost of a
    # heavyweight dependency (lxml). Default stays builtin so the image needs
    # nothing extra; a policy asking for an extractor that is not installed
    # fails at startup rather than silently degrading.
    extractor: Literal["builtin", "trafilatura"] = "builtin"
    allow_private_addresses: bool = False
    # Some sites (Wikipedia among them) answer 403 to a default HTTP-library
    # agent string, so identifying honestly is a functional requirement, not
    # just etiquette. Operators should add contact details.
    user_agent: Annotated[str, Field(min_length=1, max_length=256)] = (
        "sandbox-mcp/0.2 (+https://github.com/leovilhena/sandbox-mcp)"
    )
    # Off by default (empty required_for -- deny_all provider is irrelevant
    # unless required_for names "fetch_new_domain"). When configured, a host
    # that isn't in `allow` gets a chance at approval instead of an outright
    # block -- never a way to bypass `deny`, scheme, or SSRF checks, which
    # stay hard blocks regardless. See netguard.KIND_DOMAIN_NOT_APPROVED.
    approval: ApprovalPolicy = ApprovalPolicy()

    @model_validator(mode="after")
    def _review_covers_returned_text(self) -> Self:
        # Two independent numbers that must agree: text past the review window
        # reaches the caller unreviewed while the tool still claims the content
        # was screened. The shipped example once returned 20k chars and reviewed
        # only the first 8k.
        review = self.injection_review
        if review.enabled and review.max_review_chars < self.limits.max_text_chars:
            msg = (
                f"injection_review.max_review_chars ({review.max_review_chars}) is smaller than "
                f"limits.max_text_chars ({self.limits.max_text_chars}): content past the review "
                "window would reach the caller unreviewed. Raise one or lower the other."
            )
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _allowlist_required(self) -> Self:
        # An empty allowlist would otherwise read as "allow everything" to a
        # naive matcher; make the failure explicit and loud instead.
        if not self.allow:
            msg = "fetch policy requires a non-empty 'allow' list"
            raise ValueError(msg)
        bad = sorted(s for s in self.schemes if s not in {"http", "https"})
        if bad:
            msg = f"unsupported scheme(s): {', '.join(bad)}"
            raise ValueError(msg)
        return self


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        msg = f"cannot read policy file {path}: {exc}"
        raise PolicyError(msg) from exc
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        msg = f"policy file {path} is not valid YAML: {exc}"
        raise PolicyError(msg) from exc
    if not isinstance(data, dict):
        msg = f"policy file {path} must contain a mapping at the top level"
        raise PolicyError(msg)
    return data


def load_exec_policy(path: Path) -> ExecPolicy:
    return _validate(ExecPolicy, _read_yaml(path), path)


def load_fetch_policy(path: Path) -> FetchPolicy:
    return _validate(FetchPolicy, _read_yaml(path), path)


_ModelT = TypeVar("_ModelT", bound=BaseModel)


def _validate(model: type[_ModelT], data: dict[str, Any], path: Path) -> _ModelT:
    try:
        return model.model_validate(data)
    except ValueError as exc:
        msg = f"invalid policy in {path}: {exc}"
        raise PolicyError(msg) from exc


def policy_path_from_env(var: str = "POLICY_PATH") -> Path:
    value = os.environ.get(var)
    if not value:
        msg = f"{var} is not set; refusing to start without an explicit policy"
        raise PolicyError(msg)
    return Path(value)
