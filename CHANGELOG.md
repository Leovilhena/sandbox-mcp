# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **CI was red on the first public push, in both workflows.**
  - `mypy --strict` failed on the two guarded `trafilatura` imports. The
    package is an optional extra and CI installs only `.[dev]`, so the module
    is *correctly* absent — the gap was that mypy had no override saying so.
    Fixed in config rather than by installing the extra in CI, because "the
    optional extractor is not installed" is the case the guarded imports exist
    to handle, and CI should keep exercising it.
  - The `Images` workflow could not resolve `aquasecurity/trivy-action@0.28.0`.
    Upstream tags this action `v`-prefixed (`v0.36.0`), and the unprefixed
    `0.28.0` tag this repo pinned has since been removed, so the reference
    stopped resolving. Now pinned to `v0.36.0`, which was confirmed to exist
    against the upstream ref API.

    Worth recording: Dependabot's own PR for this proposed bare `0.36.0`,
    copying the malformed style of the pin it was replacing. That tag has
    never existed, so merging that PR would have left the workflow just as
    broken.

### Changed
- `fetch_url` accepts `uri` as an alias for `url`. Small models get the
  parameter name wrong, and an argument-validation error made one answer the
  question from imagination instead of retrying. The alias is a rename only —
  the value still goes through the identical allowlist, denylist and SSRF
  checks.
- Dependency floors raised to current releases: `mcp>=1.28.1`,
  `pydantic>=2.13.4`, `PyYAML>=6.0.3`, `httpx>=0.28.1`, and the whole dev set
  including `mypy>=2.3.0`, `pytest>=9.1.1` and `ruff>=0.16.0`. Verified against
  the full suite rather than taken on trust: 225 tests, ruff and `mypy
  --strict` all pass on the upgraded toolchain.
- Both runtime images move from `python:3.12-slim` to `python:3.14-slim`, and
  3.14 joins the CI matrix — shipping images on a version CI never exercised
  was a real gap.
- GitHub Actions pinned forward: `checkout@v7`, `setup-python@v7`,
  `codeql-action@v4`, `hadolint-action@v3.3.0`.

## [0.8.0] - 2026-07-25

### Added
- **Optional bearer-token auth on the MCP transport.** Set `AUTH_TOKEN` and
  every request must carry `Authorization: Bearer <token>`, compared with
  `secrets.compare_digest`. Unset keeps the previous behaviour and logs a
  loud startup warning, so no existing deployment breaks.

  This was the one gap `SECURITY.md` did not disclose. Without it, anything
  that can reach the port gets the full tool surface — for the executor, that
  is arbitrary code execution under the policy, with loopback binding as the
  only control. It also closes the path where executed code reaches the
  server's own MCP port over the container's loopback, and it is what makes
  running the executor on separate hardware viable.

  Implemented as a plain ASGI wrapper rather than framework middleware: it is
  the only thing between the network and `run_command`, so it should be
  readable in one screen. Four container tests cover it, including that a bare
  token without the `Bearer` scheme is rejected.

## [0.7.0] - 2026-07-25

From a second independent review (Opus), after the Fable security audit. Its
sharpest findings were about *seams* — two policy fields that did not know
about each other, and a function that could not work in its own documented
deployment.

### Security
- **The injection reviewer only saw the first 8 KB of a 20 KB page.**
  `limits.max_text_chars` and `injection_review.max_review_chars` were
  independent numbers, and the shipped example set them to 20000 and 8000 — so
  12,000 characters per page reached the caller unreviewed while the tool still
  reported the content as screened. Now cross-validated at load, and the
  example policy ships 8000/8000.
- **`SECURITY.md` now discloses two gaps it previously did not:** the MCP
  transport is unauthenticated (and the images default to `HOST=0.0.0.0`, so
  loopback binding is doing real work), and there is no concept of a principal
  anywhere — workspace, cache, rate limiter, and approval queue are all global,
  so these servers must not be exposed to more than one caller.
- `AuditLog.preflight()` now warns when the audit directory is group- or
  world-readable, and both README quick-starts use `mkdir -m 700`.

### Fixed
- **`workspace reset` could not work in any documented deployment.** It called
  `rmtree` on the workspace root, which is a tmpfs *mountpoint*, so it deleted
  the contents and then failed with `EBUSY` — leaving the caller told it had
  failed and no audit record written. It now clears contents rather than the
  root.
- `workspace write` is audited. A script assembled there and run via the shell
  previously left only the invocation in the trail, not what was executed.
- `APPROVAL_REQUESTED` and `APPROVAL_DENIED` were declared and never emitted,
  so any alerting built on them would have been silent forever.

### Added
- `injection_review.keep_alive` (default `30m`). On a machine where the chat
  model already fills the card, a long window means one web fetch evicts the
  chat model for that entire time.

## [0.6.0] - 2026-07-25

### Changed
- **BREAKING — the executor's tool surface went from 8 tools to 4.**
  `write_file`/`read_file`/`list_files`/`reset_workspace` are now
  `workspace(action, path, content)`, and `list_skills`/`read_skill`/
  `save_skill` are now `skill(action, path, content)`.

  Two reasons, both measured. Each schema costs ~1.8 KB in every prompt, and
  on a small local model the prompt budget is the binding constraint. More
  pointedly, the *names* were causing harm: asked to "**List** all 12 months of
  the year", the model called `list_files` and answered about the sandbox
  instead. Nouns with an explicit action do not collide with ordinary English.

### Added
- **Optional `trafilatura` extractor**, selected by `extractor:` in fetch
  policy (`builtin` remains the default). The builtin stdlib stripper drops
  scripts, styles and site chrome but leaves page furniture; trafilatura is a
  real content extractor. It is a heavyweight dependency (pulls lxml), so it
  is an opt-in extra rather than a base requirement, and a policy naming it
  when it is not installed **fails at startup** rather than on first fetch.
  It falls back to the builtin extractor rather than returning nothing, since
  an empty result is indistinguishable from a genuinely empty page.

## [0.5.0] - 2026-07-25

Everything here comes from an independent audit by a different model
(`AUDIT-fable5-2026-07-25.md`, in the tree). Its most useful findings were
about controls that *looked* verified and were not.

### Security
- **BREAKING — a bare hostname in `allow`/`deny` now matches only that host.**
  It previously matched every subdomain too: `*.` was stripped and both forms
  suffix-matched identically, so `docs.python.org` also allowed
  `evil.docs.python.org`. There was no way to express "this host and not its
  subtree". Subdomains are frequently a different trust boundary from their
  apex, so this silently widened every bare entry. The change **narrows**
  existing policies, which is the safe direction; add `*.` where you relied on
  the old behaviour.
- **`perl-base` is purged from the executor image.** It carried 8 of the 23
  HIGH/CRITICAL CVEs, including **all four CRITICALs**, none with an upstream
  fix; it was also an interpreter the language allowlist does not gate. The
  image now scans **15 HIGH, 0 CRITICAL**, and the build fails if `perl`
  reappears.
- CI now **fails on CRITICAL** image CVEs, and reports HIGH to code scanning.

### Fixed
- **Two container tests were vacuous** — they passed with the control they
  claimed to verify deleted:
  - `test_sleeping_process_is_killed_at_the_wall_cap` asserted on the string
    `"timed out"`, which is set the moment `proc.wait()` raises — *before* any
    kill is attempted — and then checked for the absence of a string no code
    path ever emits. It passed with `CAP_KILL` removed and the process still
    running. It now records the sandboxed process's own PID and asserts the
    process is actually gone.
  - `test_fork_bomb_does_not_degrade_the_sandbox` used `echo HEALTHY` as its
    canary; `echo` is a bash builtin and never forks, so it succeeded with the
    process budget fully exhausted. It passed with the unconditional
    process-group sweep removed. The canary now forks a real process.

  Both rewrites were verified the only way that means anything: by deleting
  `CAP_KILL` and the sweep again and confirming the tests go red.

### Notes
- Migrating to Alpine was measured, not assumed: it eliminates all 23 CVEs but
  musl's resolver hangs for the full wall-clock timeout under `--dns=none`
  (glibc fails in ~0.4s) and the killed process becomes a permanent zombie,
  reaching the fork-bomb-survivor failure by a new route. Not a safe swap yet.
  Raw rlimit behaviour was verified identical on musl and glibc.

## [0.4.0] - 2026-07-25

### Added
- **`contrib/approval-broker/`** — a reference implementation of the other half
  of `file_queue`. Until now the sandbox wrote `pending/<id>.json` and blocked,
  and nothing ever answered: every tool in `approval.required_for` could only
  time out and deny. Standard library only, one file, with console and Telegram
  adapters. Deliberately outside `src/` so it can never be built into the
  sandbox image.
- **Skills** (`skills:` in exec policy): a durable directory of reusable
  scripts, with `list_skills`, `read_skill`, and — only when
  `writable: true` — `save_skill`. Off by default.

### Changed
- **`limits.max_output_bytes` now defaults to 8000, was 200000.** Output goes
  straight into the caller's context, where 200 kB is roughly 50k tokens *per
  call*; bulk results belong in the workspace, where they cost nothing until
  something reads them back. Raise it in policy if you need the old behaviour.
- **Truncated output keeps the head *and* the tail.** Head-only truncation
  discarded exactly what is usually wanted: a command that fails after a lot of
  output puts its traceback last. The marker now reports the omitted byte count.

### Security
- **Skills are read-only by default.** A persistent, writable store of
  executable code is somewhere a prompt injection can leave something behind
  for a later, unrelated call to pick up — a different threat from anything
  else here, where every workspace is a tmpfs that dies with the container.
  When `writable` is false the `save_skill` tool is not registered at all
  rather than registered and failing: an absent tool cannot be talked into
  trying. Skills are never executed implicitly; they are inert files the caller
  may choose to run through the normal gated tools.
- **The broker's Telegram adapter honours only the configured chat id.** A bot
  username is discoverable, so without that check a stranger could approve
  arbitrary sandbox commands with nothing but the bot's handle.
- **Request ids are validated before becoming filenames** in the broker, and
  decisions are written atomically (temp file, then rename) — the sandbox polls
  for that path, and a half-written file would parse as a denial.
- Approval detail shown to a human is truncated, so an enormous or hostile
  command cannot flood the notification channel.

## [0.3.0] - 2026-07-25

### Added
- **API routes**: policy may declare that a page URL be rewritten to the
  site's JSON API for the same content, with a host pattern, a path regex, a
  URL template, and the fields to extract. No per-site code.

  This closes a measured regression against `wiki-fetch`, which returned 435
  characters of clean prose where the generic fetcher returned ~8000 of page
  furniture — not because it was better written, but because it asked for a
  different resource. With a route, the same article now yields 559 characters
  of clean prose.

### Security
- **A route is a rewrite, never a bypass.** The rewritten URL is re-validated
  against the allowlist, denylist, and SSRF guard before anything is
  requested; a route pointing off-allowlist or at a private address is
  refused. Two tests exist solely to prove this.
- **Substituted values are percent-encoded** with an empty safe set, so a
  title containing `/`, `?`, `#`, or `..` cannot climb out of its path
  segment and address a different endpoint.
- **Substitution is not `str.format`.** Format strings reach attributes and
  indexes (`{host.__class__}`) and these values derive from a caller-supplied
  URL; an explicit regex over `{name}` tokens is used instead.
- **Route errors are load-time failures.** An invalid path regex, or a URL
  template naming a placeholder no capture group provides, refuses startup
  rather than failing on the first request that happens to take that route.
- Regex matching is length-bounded: policy is trusted, but a pathological
  pattern against an unbounded caller-supplied path is a hang.

### Documentation
- The User-Agent is documented as deliberately **policy-only**. A
  caller-settable header sent to an allowlisted host is an exfiltration
  channel, which is the property the two-container split exists to prevent.

## [0.2.0] - 2026-07-25

### Added
- `sandbox-fetch` MCP server: `fetch_url`, over streamable HTTP. Has network
  egress and no ability to execute anything, the mirror image of the executor.
- Egress guard (`netguard.py`): scheme check, host allow/deny lists matched on
  label boundaries, and SSRF rejection of private, loopback, link-local,
  multicast, reserved, and unspecified addresses — including IPv4-mapped IPv6.
  Every check re-runs on **each redirect hop**, since each hop is a real
  request the process makes.
- Bounded fetching (`fetcher.py`): manual redirect following with a hop limit,
  a byte cap counted while streaming, HTML-to-text extraction that drops
  scripts, styles, and site chrome, a per-minute rate limit, and an LRU cache.
- Pluggable injection review (`injection.py`) against any OpenAI- or
  Ollama-shaped chat endpoint, supplied by policy rather than hardcoded, and
  tolerant of models that wrap their JSON verdict in commentary.
- `AuditLog.preflight()`, run at startup, warning loudly when the configured
  audit path is unwritable instead of leaving an empty trail.
- `user_agent` policy field.
- 37 further tests (148 total, 30 of them against real containers).

### Changed
- `make check` now runs every test that needs no container, rather than
  `tests/unit` only — most of `tests/security` never needed one, and was being
  skipped by the gate that was supposed to cover it.
- `make scan-image` scans both images.

### Security
Findings from building the fetcher, each now covered by a test:

- **The audit trail silently went nowhere.** A bind-mounted audit directory is
  owned by the host user, which maps to uid 0 inside a rootless container,
  while the fetcher runs as uid 10003 — so every write failed and fell back to
  stderr. The records survived, but the file operators would actually read
  stayed empty. Fixed by documenting `--userns=keep-id:uid=10003,gid=10003`,
  and by a startup preflight that says so out loud.
- **Redirect revalidation is per-hop, not final-URL-only.** Checking only the
  URL a redirect chain ends on would let an intermediate hop hit an internal
  address, which is a live SSRF regardless of where the chain finishes.
- **URLs carrying credentials are refused.** `https://allowed.example@evil.example`
  reads as allowlisted to a human and resolves to the attacker's host.
- **Size caps are enforced while streaming**, never from `Content-Length`,
  which the remote server controls and can understate.
- Unicode hostnames are punycode-normalized before matching, so one name
  cannot have two spellings that disagree about whether it is allowlisted.

Known, documented in `SECURITY.md` rather than fixed:

- A DNS rebind between the address check and the connection is not prevented;
  the resolved address is not pinned for the request.
- Text extraction is generic, so some page furniture survives it.

## [0.1.0] - 2026-07-25

### Added
- `sandbox-exec` MCP server: `write_file`, `read_file`, `list_files`,
  `run_script`, `run_command`, `reset_workspace`, over streamable HTTP.
- Policy layer (`config.py`): YAML, validated with pydantic, mounted
  read-only. Unknown keys are rejected so a typo cannot silently disable a
  control, and a missing or malformed policy refuses startup rather than
  falling back to permissive defaults.
- Layered runaway containment (`limits.py`): `RLIMIT_CPU` for busy loops,
  wall-clock timeout with process-group kill for sleeping ones, `RLIMIT_AS`,
  `RLIMIT_NPROC`, `RLIMIT_FSIZE`, and byte-budgeted output captured through
  files rather than pipes.
- Privilege separation: the server runs as container-root and drops to a
  dedicated uid per call; server code and the audit log are unreadable and
  unwritable to that uid.
- Workspace confinement (`workspace.py`): traversal, absolute paths, and
  symlinks pointing outside the root are rejected; per-workspace byte quota.
- Transport-agnostic approval (`approval.py`): `deny_all` (default),
  `file_queue`, `command`, `webhook`. Every provider denies on timeout or
  error. The executor has no network, so `file_queue` carries decisions over
  a bind-mounted directory and no transport is baked into this project.
- JSONL audit trail (`audit.py`), falling back to stderr if its mount is
  absent rather than dropping records.
- Adversarial test suite: 80 tests, including 18 that run against a real
  container and attempt each attack the design claims to stop.
- `make check` gate chain: ruff (with flake8-bandit rules), mypy --strict,
  bandit, pip-audit.
- `SECURITY.md` documenting the threat model and, explicitly, the non-goals.

### Security
Findings from building the adversarial suite, each now covered by a test:

- **Fork-bomb survivors outlived the call.** A backgrounded bomb exits 0
  immediately, so nothing cleaned up after it, and its children consumed the
  exec user's entire `RLIMIT_NPROC` budget until the container restarted —
  one call could permanently degrade the sandbox. The process group is now
  swept unconditionally, not only on timeout.
- **The timeout could not kill anything in-container.** Signalling another
  uid's processes needs `CAP_KILL`, which was not granted. An infinite loop
  still died on the CPU rlimit, but a sleeping process silently outlived its
  timeout. `CAP_KILL` is now required and documented.
- **`--network=none` is not usable here** and its obvious replacement leaks:
  it makes the MCP port unreachable, while a plain internal network still
  resolves DNS, and DNS alone is an exfiltration channel. The documented
  configuration is an internal network plus `--dns=none`, verified by test.
- **`PATH` was inherited from the server's environment**, letting the host's
  `PATH` decide which binaries executed code could reach. It is now fixed.

Known, documented in `SECURITY.md` rather than fixed:

- The language allowlist constrains `run_script` only. With the shell
  enabled, `run_command` can reach any interpreter in the image.
- The `python:3.12-slim` base carries 23 HIGH/CRITICAL CVEs with no upstream
  fix available (mostly `perl-base`); `make scan-image` reports them.

[Unreleased]: https://github.com/leovilhena/sandbox-mcp/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/leovilhena/sandbox-mcp/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/leovilhena/sandbox-mcp/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/leovilhena/sandbox-mcp/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/leovilhena/sandbox-mcp/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/leovilhena/sandbox-mcp/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/leovilhena/sandbox-mcp/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/leovilhena/sandbox-mcp/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/leovilhena/sandbox-mcp/releases/tag/v0.1.0
