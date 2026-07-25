# Contributing

Thanks for looking. This project runs untrusted code for a living, so the bar
for changes is a little different from most repos — the rules below are about
that, not about style preferences.

## The one rule that matters

**A change that widens what the sandbox permits must arrive with an
adversarial test that fails without it.**

Every security property here is covered by a test that actively attempts the
attack. If your change means DNS could resolve, a process could outlive its
timeout, a path could escape the workspace, or a URL could reach a host the
allowlist would refuse — there must be a test that would have caught it.

This is not bureaucracy. Six real bugs in this codebase were found by running
the container, not by reading the code:

- `--network=none` makes the MCP port unreachable, and the obvious replacement
  still resolves DNS — which is an exfiltration channel by itself.
- The wall-clock timeout could not kill anything, because signalling across
  uids needs `CAP_KILL`.
- Fork-bomb survivors outlived their call and degraded the sandbox until
  restart.
- `RLIMIT_NPROC` counts per-UID system-wide, not per process tree.
- `PATH` was inherited from the host environment.
- The audit trail silently wrote nowhere on a uid-mismatched bind mount.

None of those were visible in review.

## Getting set up

```bash
make install     # venv + dev extras
make check       # everything that needs no container
make build       # both images
make test-security   # the adversarial suite against real containers
```

`make check` must pass before anything is "done". It runs ruff (including the
flake8-bandit `S` rules), `mypy --strict`, bandit, pip-audit, and every test
that does not need a container.

Podman is assumed; set `CONTAINER_ENGINE=docker` if you prefer.

## Style

- **Comments explain *why*, not *what*.** A comment earns its place by
  recording a decision, a constraint, or a trap — "why this limit exists",
  "why this check is ordered this way". Narration of the code below it does
  not.
- **DRY.** Shared logic lives in the core modules; the two servers must not
  grow parallel copies of the same thing.
- Full type annotations. `mypy --strict` is not optional.
- Prefer failing closed. Every ambiguous state should resolve to "deny".

## Security changes

- New policy fields default to the **narrow** value. A policy that omits a
  field must never end up more permissive than one that sets it.
- A malformed policy is a startup failure, never a fallback to permissive.
- If you add a capability the sandbox did not have, say so in `SECURITY.md` —
  under "what it defends against" if it holds, or under the non-goals if it
  does not. Stating a limitation honestly is more valuable than a guarantee
  that quietly does not hold.

## Reporting a vulnerability

Please do not open a public issue for an unreported vulnerability. See
[SECURITY.md](SECURITY.md).

## Changelog

Update `CHANGELOG.md` in the same change, under `[Unreleased]`. Security-
relevant entries go under a `### Security` heading and should say what could
have gone wrong, not just what changed.
