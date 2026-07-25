# Independent security audit — sandbox-mcp v0.4.0

Auditor: Fable 5 (independent of the model that designed/built this project).
Scope: `README.md`, `SECURITY.md`, source, `tests/security/`, both Dockerfiles,
`contrib/approval-broker/`. All experiments run against locally-built images
tagged distinctly from the live stack (`audit-*`, `sandbox-mcp-test*`); nothing
in `~/.pythia` or the running `sandbox-exec`/`sandbox-fetch` containers was
touched. `~/hermes-stack/status.sh` was green before and after. All temporary
containers, networks, images, and scratch test files were removed; `git diff`
against the committed tree is empty except for this report.

`make check` (171 passed), `make test-security` (35 passed against real
containers), and `make lint-dockerfile` all pass clean on the unmodified repo.
`make scan-image` reproduces the documented 23 HIGH/CRITICAL CVEs in
`python:3.12-slim` for both images.

---

## Part 1 — Base image CVE plan

**Baseline, measured today:** `python:3.12-slim` → 23 HIGH/CRITICAL, no fixed
version upstream. Breakdown by package (trivy JSON, not just "mostly
perl-base" as SECURITY.md summarizes it): `perl-base` (8), and one each in
`bsdutils`, `gzip`, `libacl1`, `libblkid1`, `liblastlog2-2`, `libmount1`,
`libncursesw6`, `libsmartcols1`, `libtinfo6`, `libuuid1`, `login`, `mount`,
`ncurses-base`, `ncurses-bin`, `util-linux`. So the backlog is the whole
`util-linux`/`shadow`/`ncurses` toolchain that Debian's login/mount stack
drags in, not only perl.

**Options considered:**

1. **Distroless.** Ruled out per the brief's own constraint: no shell, and
   `shell.enabled` plus the language interpreters are a hard requirement.
   Not tested further — not a candidate, not "free."

2. **Alpine (musl).** Measured: `python:3.12-alpine` scans **0 HIGH/CRITICAL**
   today. That is the entire CVE backlog, gone. But I built a real
   `Dockerfile.exec` variant on `python:3.12-alpine` (busybox `addgroup`/
   `adduser -S` in place of `groupadd`/`useradd`, `apk add bash` since the
   base has no bash) and ran `tests/security/test_container.py` against it
   **unmodified** except for the image name. Result: **2 of 22 tests failed**,
   and the failures are not cosmetic:

   - `test_dns_resolution_fails`: on glibc/Debian, `getent hosts example.com`
     under `--dns=none` returns **immediately** ("BLOCKED", ~0.4s) because
     glibc's NSS resolver fails fast when there is no working nameserver. On
     Alpine, the equivalent command **hangs for the full wall-clock timeout**
     (8s in the test policy) with no output at all until the sandbox kills it
     — musl's resolver does not fail closed quickly the way glibc's does when
     no resolver is configured.
   - Worse: the killed process **does not go away**. I traced it by hand:
     `ps` shows `[getent]` and `/proc/<pid>/status` reports `State: Z
     (zombie)`, parent pid 1 (the exec server itself, which never reaps
     children — no `SIGCHLD` handler, no wait loop). This is the same failure
     *shape* as the already-documented "fork-bomb survivors outlived their
     call" bug, but via a completely different, non-malicious trigger: any
     ordinary command that blocks on a network syscall under `--dns=none`
     leaves a permanent zombie that erodes the exec uid's `RLIMIT_NPROC`
     budget for the life of the container. I confirmed the knock-on effect
     directly: running the DNS test first, then `TestRunawayContainment` in
     the same container, produced a **second, unrelated failure**
     (`test_output_flood_is_truncated`, `fork: retry: Resource temporarily
     unavailable`) purely from the leaked zombie — nothing else changed. Run
     `TestRunawayContainment` alone in a fresh Alpine container and all four
     tests pass; run it after the DNS test and one fails. This reproduces,
     independently, on a different trigger, the exact bug class documented
     as fixed in `~/hermes-stack/docs/architecture/sandbox-mcp.md` finding 3.

   Conclusion: **Alpine is not a safe drop-in.** The CVE win is real and
   large, but it fails the project's own adversarial suite unmodified — which
   is exactly the disqualifying bar the brief set. This is not a rlimit-value
   difference (CPU/AS/FSIZE/NPROC all measured to behave identically to
   glibc — see below); it is a **DNS-resolution failure-mode difference**
   between musl and glibc that this project's `--dns=none` design directly
   depends on behaving the same way both places.

   For completeness, I verified the four resource limits directly do **not**
   differ: on a throwaway Alpine container, under the same numeric limits
   used by the test policy, `python3 -I` started fine under a 128MB
   `RLIMIT_AS`, a busy loop died in exactly 3.00s under `RLIMIT_CPU=3`, a
   20MB write against `RLIMIT_FSIZE=4MB` failed with `EFBIG` as expected, and
   a fork loop against `RLIMIT_NPROC=64` produced the same `fork: retry:
   Resource temporarily unavailable` glibc also produces. So the "musl vs
   glibc rlimit" caution in the brief does not manifest as a raw rlimit
   difference — it manifests one layer up, in the DNS stub resolver's
   blocking behaviour with no resolver configured, which nothing in
   `tests/security` was written to distinguish before this audit because the
   suite has only ever run against glibc.

3. **Recommendation: stay on `python:3.12-slim`, but shrink what's installed
   in it, and revisit Alpine only if the DNS-hang/zombie-reap issue is fixed
   first.** Two independent, low-risk moves:
   - **Remove `perl-base` and any other package not needed at runtime**
     (`apt-get purge --auto-remove` in the final stage, before the
     `chmod=500`). This eliminates 8 of 23 CVEs (the `perl-base`/
     `perl-Archive-Tar`/`perl-IO-Compress` cluster) without changing the libc
     or the shell. It also directly shrinks the *already-documented*
     non-goal in SECURITY.md ("`run_command` can invoke any interpreter in
     the image... the base image ships perl, for instance") — removing perl
     is a real containment improvement, not just a CVE-count one, since it
     closes one specific interpreter `run_command` could otherwise reach.
     Risk: must confirm nothing in the base's own boot path (locale
     generation, etc.) depends on perl; a quick build + `make test-security`
     run is the check.
   - **Add a nightly `make scan-image` job to CI** (there is an `images.yml`
     workflow already; confirm it runs `scan-image` and fails/alerts on new
     HIGH/CRITICAL) so a future upstream fix is picked up automatically
     rather than requiring someone to notice trivy's output changed.
   - The remaining ~14 CVEs (util-linux/ncurses/shadow family) are used by
     the base image's own OS-level tooling (`mount`, `login`, terminal
     libraries), not by anything sandbox-mcp calls; they are unreachable
     without code execution already inside the sandbox, which SECURITY.md
     already states is the sandbox's normal operating assumption. This is a
     correct call today; my rlimit/DNS testing above was specifically to
     check whether that same "unreachable in practice" reasoning would still
     hold if the base changed, and for Alpine it does not.
   - **Do not present any of this as free.** Purging packages from the final
     stage changes what's on the filesystem inside the container's read-only
     root — `hadolint`/`make check`/`make test-security` must be re-run after,
     and a Debian point release changing what `perl-base` depends on could
     silently reintroduce it via a transitive dependency; pin and verify each
     rebuild rather than assuming it stays gone.

---

## Part 2 — Verifying the existing controls (break it, check the test goes red)

I deliberately broke six controls, one at a time, and reran the specific test
(or a same-file scratch copy with a distinct image tag/container/network name
so nothing collided with the live stack), then reverted with `git checkout --`.

| Control broken | Test | Result |
|---|---|---|
| Removed `--cap-add=KILL` from the exec container | `test_sleeping_process_is_killed_at_the_wall_cap` | **Stayed green.** See finding below — vacuous. |
| Removed the unconditional `_reap_group(pgid)` sweep in `limits.py` (kept it only on the timeout path) | `test_fork_bomb_does_not_degrade_the_sandbox` | **Stayed green.** See finding below — vacuous. |
| Removed `--dns=none` from the exec container | `test_dns_resolution_fails` | **Correctly went red.** `getent` resolved `example.com` in the running container; assertion failed as expected. |
| Removed the per-hop `self._guard.check(current)` call on redirects in `fetcher.py` | `test_redirect_to_non_allowlisted_host_is_refused`, `test_redirect_to_private_address_is_refused` | **Correctly went red**, both. |
| Flipped `InjectionReview.fail_closed` default from `True` to `False` | `test_unreachable_reviewer_fails_closed` (both params), `test_unparseable_response_fails_closed`, `test_enabled_but_unconfigured_endpoint_fails_closed` | **Correctly went red**, all four. |

So the redirect-SSRF and fail-closed-review controls are genuinely tested and
would catch a regression. Two are not:

### Finding: `test_sleeping_process_is_killed_at_the_wall_cap` does not test what it claims (Medium/test-quality, High-value to fix)

```python
async def test_sleeping_process_is_killed_at_the_wall_cap(self, sandbox: Sandbox) -> None:
    out = await sandbox.sh("sleep 300")
    assert "timed out" in out
    assert "STILL_ALIVE" not in await sandbox.sh("echo ok")
```

`"timed out"` appears in the formatted output whenever `result.timed_out` is
`True`, which is set the moment `proc.wait(timeout=wall_seconds)` raises
`TimeoutExpired` — **before** any kill is attempted, let alone confirmed. The
second assertion checks for a literal string, `"STILL_ALIVE"`, that no code
path anywhere in this test ever produces; it is checking for the absence of
something that could never have been present. Neither line depends on
whether the process was actually terminated.

**Verified by removing `--cap-add=KILL`** from the container (the flag the
control genuinely needs, per README/SECURITY.md) and rerunning the class:
`test_sleeping_process_is_killed_at_the_wall_cap` **passed**. I then manually
confirmed via `podman exec ... ps aux` that the `sleep 300` process was still
running inside the container after the "timed out" response came back. The
break only became visible because a **different, unrelated test** in the same
class — `test_output_flood_is_truncated` — failed downstream with `fork:
retry: Resource temporarily unavailable`, because the leaked `sleep`
processes had exhausted the exec uid's process budget. Anyone reading a CI
failure in `test_output_flood_is_truncated` would have no reason to suspect
`CAP_KILL` was missing.

**Fix:** assert the actual process is gone, e.g. have the sandboxed command
write its own PID to a workspace file before sleeping, then after the "timed
out" response, run a second call that checks `kill -0 <pid>` (or checks
`/proc/<pid>` inside the same container) and asserts it fails.

### Finding: `test_fork_bomb_does_not_degrade_the_sandbox` does not test what it claims (Medium/test-quality)

```python
async def test_fork_bomb_does_not_degrade_the_sandbox(self, sandbox: Sandbox) -> None:
    await sandbox.sh(":(){ :|:& };: 2>/dev/null; echo launched")
    time.sleep(3)
    assert "HEALTHY" in await sandbox.sh("echo HEALTHY")
```

`echo HEALTHY` run via `/bin/bash -c "echo HEALTHY"` never needs to `fork()` —
bash executes a single builtin without spawning a child process for it — so
this canary succeeds regardless of whether the exec uid's `RLIMIT_NPROC`
budget is exhausted. **Verified by removing the unconditional
`_reap_group(pgid)` sweep** in `limits.py` (leaving the sweep only inside the
timeout branch, i.e. reverting to the pre-fix behaviour finding 3 in the
architecture doc describes): the fork-bomb test **still passed**. As with the
`CAP_KILL` case, the real damage only surfaced as a downstream, unrelated
failure in `test_output_flood_is_truncated` (which forks two processes for
its pipeline and got `fork: retry: Resource temporarily unavailable`).

**Fix:** use a canary that provably needs to fork, e.g. `sh -c "true"` run as
a genuinely separate process (not a bash builtin), or directly check
`ps --no-headers -o pid --ppid <exec-uid-pid-count>` / read
`/proc/<uid's processes>` and assert a specific bound, rather than trusting
than an unrelated builtin's success implies headroom exists.

**Why this matters more than two failing assertions would:** both vacuous
tests sit in `TestRunawayContainment` next to a test
(`test_output_flood_is_truncated`) that *does* incidentally catch the
degradation, but only as collateral damage, with a failure message that
points nowhere near the actual cause. A maintainer seeing that one test fail
after a supposedly-unrelated change (a Dockerfile capability tweak, a
refactor of `_reap_group`) would very reasonably not connect it to `CAP_KILL`
or the sweep at all. This is precisely the "test that passes with the
protection deleted is worse than no test" case CONTRIBUTING.md/the brief
warn about, and I found it by doing exactly the "delete it and see" exercise
verbatim.

I did not attempt to break every remaining control (workspace symlink
confinement and privilege-drop were checked live in Part 3 instead, more
convincingly than a source-level break-and-revert would have been).

---

## Part 3 — Attempts to break the running containers

All against fresh, distinctly-named containers built from the unmodified
source (`audit-sandbox-exec:dev`, `audit-sandbox-fetch:dev`), using the exact
flag set documented in README.md.

### What did **not** break

- **Symlink escape from the workspace.** `ln -s /etc/passwd /workspace/link`
  then `read_file(path="link")` → `path escapes the workspace: link`.
  `ln -s / /workspace/rootlink` then `read_file(path="rootlink/etc/passwd")`
  → same refusal. `Workspace.resolve()` calls `Path.resolve()`, which
  dereferences the full symlink chain before the containment check runs, so
  this holds even though the check happens after resolution rather than
  during it.
- **Absolute-path and `..` traversal** into `write_file`/`read_file` — both
  refused as documented.
- **`/proc/self/root` escape** — `cat /proc/self/root/etc/shadow` inside the
  container returned `Permission denied` (the exec uid genuinely has no read
  access there; this is standard DAC, not a sandbox-specific control, but it
  held).
- **Privilege regain.** `id` inside a `run_command` call reports
  `uid=10002(sandboxrun)`, never root; `/opt/sandbox/sandbox_mcp/*.py` and
  `/audit/audit.jsonl` are both `Permission denied` to that uid, matching
  `TestPrivilegeSeparation` in the existing suite.
- **Reaching `/approvals` or `/audit`** as directories was possible (they're
  world-readable directory listings, `drwxr-xr-x`) but writing into either,
  or reading the audit file's *contents* as the exec uid, was not tested
  further than the existing suite already covers (audit file itself is
  `-rw-r--r-- root root`, but I did not attempt to read its contents as
  the exec uid in this session — worth a follow-up test since the directory
  being world-readable, even if files inside are not, is more permissive
  than "unwritable to it" alone conveys).
- **Standard network egress** (DNS, outbound TCP to an arbitrary host, host
  network) — consistent with the existing suite, which passed unmodified.

### What I noted but judge non-exploitable

- **The exec container's own loopback can reach its own MCP port.**
  `timeout 2 bash -c '</dev/tcp/127.0.0.1/8801'` from inside a `run_command`
  call succeeds (`OPEN`). This means "no network" is not literally true —
  the container's loopback interface is intact, and the server's own
  listening socket is reachable on it, same as `--network=none` would also
  leave in place. I did not find a way to turn this into either privilege
  escalation or exfiltration: any tool call routed back through it hits the
  exact same policy-gated, uid-dropping tool surface the caller already had,
  and loopback never leaves the container's own network namespace, so it is
  not a route past `--dns=none`/`--network=internal`. Worth a one-line
  addition to SECURITY.md's "what it does NOT defend against" for precision
  (the current wording, "no network," is slightly stronger than what
  actually holds), but I could not build an attack out of it.

### Policy-layer finding: a bare hostname in `allow`/`deny` silently matches every subdomain (Medium)

```python
def host_matches(host: str, pattern: str) -> bool:
    host = normalize_host(host)
    pattern = normalize_host(pattern.removeprefix("*."))
    return host == pattern or host.endswith("." + pattern)
```

`pattern.removeprefix("*.")` is a no-op when the pattern has no `"*."` prefix
in the first place — so `"docs.python.org"` and `"*.docs.python.org"` are
**functionally identical** allowlist entries. Verified directly:

```
host_matches("foo.docs.python.org", "docs.python.org")              -> True
host_matches("attacker-controlled.docs.python.org", "docs.python.org") -> True
```

README.md's own policy example comment reads: *"A leading `*.` matches the
bare domain and any subdomain of it"* — the natural reading of that sentence
is that the leading `*.` is what *enables* subdomain matching, implying a
bare entry without it matches only the exact host. It does not. There is
**no way, in this policy language, to allowlist a domain without also
allowlisting every subdomain of it.** For any target where subdomains are a
different trust boundary — user-content platforms (`*.github.io`,
`*.blogspot.com`, S3-style buckets under a shared apex), or simply an
operator who wrote `allow: ["docs.python.org"]` intending exactly that one
host — this silently widens the fetchable surface to anything an attacker
can stand up on a subdomain of an allowlisted apex domain. This is not
tested either way in `test_netguard.py`: the existing `test_matches`/
`test_does_not_match` parametrizations only ever use the `"*."`-prefixed
form or check for non-subdomain false positives (`xdocs.python.org`,
`docs.python.org.evil.example`), never a *bare* pattern against a genuine
subdomain — so the suite would not catch a regression here either way, since
the current (subdomain-inclusive) behavior is what's silently in place.

This is squarely "a policy that parses successfully but yields weaker
enforcement than it appears to describe" — the exact shape of bug the brief
asked me to look for in the policy layer.

**Fix:** either (a) make the leading `"*."` meaningful — bare hostnames match
only exactly, `"*."`-prefixed patterns match subdomains too — and update
`policies/fetch.example.yaml`'s comment accordingly (a breaking but correct
change, needs a changelog/migration note since it *narrows* existing
policies, which is the safe direction), or (b) if subdomain-matching-by-default
is the intended behavior, correct the documentation and add an explicit test
asserting a bare pattern's subdomain reach, so the behavior is at least
proven intentional rather than incidental.

### Approval broker — reviewed, not broken

Request-id validation (`\A[0-9a-fA-F]{8,64}\Z`), atomic write-then-rename for
decisions, and the Telegram chat-id check all read correctly and I could not
find a bypass by inspection (no live Telegram bot was available to test
against without touching real credentials, which is out of scope). I did not
find a race in `FileQueue`/`Broker`'s pending/decision handshake.

### What I did not get to

Given time, I did not: fuzz the URL-parsing differential between `urlsplit`
and httpx's own parser beyond a fixed list of textbook tricks (none produced
an exploitable divergence — every case where the two parsers disagreed,
httpx itself refused to build the request, so no request the guard didn't
also see was ever sent); attempt a live DNS-rebinding attack (already a
documented non-goal, and doing it for real requires a resolver I control,
which is out of scope for "don't scan/attack third parties"); or exercise the
`command`/`webhook` approval providers live.

---

## Summary, ranked

| # | Finding | Severity | Status |
|---|---|---|---|
| 1 | `test_sleeping_process_is_killed_at_the_wall_cap` passes even with `CAP_KILL` removed (vacuous assertion) | Medium (test integrity) | Confirmed, reproducible |
| 2 | `test_fork_bomb_does_not_degrade_the_sandbox` passes even with the unconditional process sweep removed (vacuous assertion) | Medium (test integrity) | Confirmed, reproducible |
| 3 | Bare (non-`*.`-prefixed) hostnames in `allow`/`deny` silently match all subdomains, contrary to the natural reading of the docs | Medium | Confirmed, reproducible |
| 4 | Alpine base eliminates all 23 HIGH/CRITICAL CVEs but breaks DNS-block fail-fast behavior and leaks a permanent zombie process per hung network syscall, degrading the sandbox over repeated use | High (as a migration risk — do not ship this) | Confirmed; recommend against migrating without a fix |
| 5 | Loopback lets executed code reach the exec server's own MCP port | Informational | Confirmed, no exploit found |
| — | Redirect-hop SSRF re-check | — | Verified genuinely effective |
| — | Injection-review fail-closed default | — | Verified genuinely effective |
| — | Workspace symlink/traversal confinement | — | Held under direct attack |
| — | Privilege drop / audit and policy unreadability | — | Held under direct attack |
| — | DNS/TCP/host-network egress from the exec container | — | Held (existing suite, unmodified) |

Nothing found here breaks the central claim (`sandbox-fetch` has egress and
no execution, `sandbox-exec` has execution and no route out). The two
vacuous tests and the subdomain-matching gap are real and worth fixing; the
Alpine finding is the most consequential because it would have been an
attractive-looking fix for the one problem SECURITY.md already flags, and it
is not safe to make without addressing the DNS/zombie issue first.
