# Security model

This project exists to run untrusted work — LLM-authored scripts, shell
commands, and fetched web content — without giving that work access to the
host or to the agent that requested it. This document states what it
defends against, and, just as importantly, what it does not.

## Design principle

Two servers, split on the axis that matters:

| | `sandbox-fetch` | `sandbox-exec` |
|---|---|---|
| Network | egress, allowlisted | **none** |
| Code execution | none | yes |

Neither container can both execute arbitrary code *and* reach the network.
A prompt injection embedded in fetched content has no execution path. Code
that runs has no route to exfiltrate what it finds. Keeping these separate
is the single most valuable property here, and it is why they are not
merged into one convenient server.

## What it defends against

- **Escape into the agent process.** Nothing runs as a subprocess of the
  calling agent. The MCP boundary is a network call to a separate container.
- **Exfiltration from executed code.** `--network=none` on the executor.
  Verified by test, not assumed: DNS resolution itself fails inside.
- **Runaway resource consumption.** Layered and independent:
  `RLIMIT_CPU` (busy loops), wall-clock timeout with process-group `SIGKILL`
  (sleep/IO loops), `RLIMIT_NPROC` + `--pids-limit` (fork bombs),
  `RLIMIT_AS` + `--memory`, `RLIMIT_FSIZE` + tmpfs caps, byte-budgeted output.
  A CPU-second cap and a wall-clock cap catch different failures; both exist.
- **Tampering with policy or audit trail.** Executed code runs as a
  different uid than the server. Server code is unreadable to it; the audit
  log is unwritable to it.
- **Self-modification of policy.** The policy file is mounted read-only.
  The container cannot rewrite its own rules.
- **SSRF.** Hostnames are resolved and checked against private/loopback/
  link-local ranges before connecting, and **re-checked after every
  redirect** — a redirect chain cannot land on an internal address after an
  initial check passed. The domain allowlist is re-applied after redirects
  for the same reason.
- **Privilege escalation inside the container.** All capabilities dropped
  except `SETUID`/`SETGID` (used solely to *drop* to the unprivileged exec
  user), `no-new-privileges`, read-only root filesystem.
- **Unreviewed content reaching the model.** Optional injection review, and
  it **fails closed**: if the reviewer is unreachable, content is withheld
  rather than passed through unreviewed.
- **Misconfiguration.** A missing or malformed policy is a startup failure,
  never a silent fallback to permissive defaults. An empty fetch allowlist —
  the shape a naive matcher reads as allow-all — is rejected explicitly.
- **Allowlist near-misses.** Host matching is on label boundaries after
  punycode normalization, so `notexample.com`, `example.com.evil.example`,
  and unicode homographs of an allowlisted name are all refused. URLs
  carrying credentials are refused outright, since they make a hostile host
  read as allowlisted.
- **Oversized responses.** The byte cap is enforced while streaming rather
  than read from `Content-Length`, which the remote server controls.
- **API routes widening reach.** A route rewrites a URL before fetching, so it
  is re-validated against the allowlist, denylist, and SSRF guard exactly like
  any other URL. Substituted values are percent-encoded with an empty safe set,
  so a caller-supplied title cannot climb out of its path segment. Substitution
  is an explicit regex over `{name}` tokens, never `str.format`, which would
  reach attributes and indexes on values derived from a caller's URL.
- **Caller-controlled outbound headers.** There are none. The User-Agent comes
  from policy and no tool parameter can change it: a header the model chooses,
  sent to an allowlisted host, would be a way to write data out of a component
  that is only supposed to read.

## What it does NOT defend against

Stating these plainly matters more than the list above.

- **Kernel-level container escapes.** The container runtime is the security
  boundary. A kernel or runtime vulnerability that permits escape defeats
  this design entirely. Run under rootless podman and keep the host patched.
- **A malicious or careless policy file.** Policy is trusted input. Someone
  who can write the policy can allowlist any domain, enable any interpreter,
  or set limits arbitrarily high. Protect it with file permissions and mount
  it read-only. It is not validated for "reasonableness", only for schema.
- **Injection review as a guarantee.** It is an LLM reviewing text; it can
  be fooled. It reduces risk, it does not eliminate it. Never treat fetched
  content as trusted merely because it passed review. A second reviewer is
  deliberately *not* used — a model reviewing the same already-injected text
  can be fooled by the same payload, so redundancy buys less than it appears.
- **The language allowlist, when the shell is enabled.** `languages:`
  constrains `run_script` only. With `shell.enabled: true`, `run_command` can
  invoke any interpreter present in the image — `python3` and `bash` are both
  there by necessity, whether or not you allowlisted them. Treat the language
  list as ergonomics, not containment. If you need it to be a boundary, set
  `shell.enabled: false`; the confinement that always holds is the container,
  the resource limits, and the unprivileged uid.

  (`perl` used to be the example here. It is now purged from the image — see
  below — which removes one interpreter but does not change the principle.)
- **Vulnerabilities in the base image.** `python:3.12-slim` carries the usual
  Debian CVE backlog. An independent audit found 23 HIGH/CRITICAL with no
  fixed version available upstream, 8 of them in `perl-base`; that package is
  now purged at build time, taking the count to **15 HIGH and 0 CRITICAL**.
  The remainder sit in `util-linux`, `ncurses`, and `shadow`, still with no
  upstream fix. None are reachable without already having code execution
  inside the sandbox, which is the sandbox's normal operating assumption, but
  they are real. Rebuild regularly and run `make scan-image`.

  Migrating to Alpine was measured rather than assumed: it eliminates all of
  them, but musl's resolver hangs for the full wall-clock timeout under
  `--dns=none` where glibc fails in ~0.4s, and the killed process becomes a
  permanent zombie that erodes the exec uid's process budget. That is the
  fork-bomb-survivor failure reached by a new, non-malicious route, so it is
  not a safe swap without fixing that first.
- **DNS rebinding.** The fetcher resolves a hostname, checks the addresses,
  and then makes the request by name — so a resolver that returns a public
  address to the check and a private one to the connection defeats the SSRF
  guard. Closing this requires pinning the checked address for the connection
  while preserving SNI and `Host`. Until then, treat the guard as a defense
  against redirects, misconfiguration, and hostile *content*, not against a
  hostile *resolver*. Running the fetcher where it has no route to anything
  internal is the stronger control, and it composes with this one.
- **Text extraction fidelity.** Extraction is generic — scripts, styles, and
  common site chrome are dropped, but page furniture still gets through on
  many sites. It is not a readability engine, and no claim is made that what
  a caller receives is exactly the article and nothing else.
- **Cache poisoning within a process.** Successful fetches are cached in
  memory keyed by URL. A page that was clean when first fetched is served
  from cache without re-review until it is evicted or the process restarts.
  Verdicts from an unreachable reviewer are never cached, so an outage does
  not withhold a page for the life of the process.
- **Multi-tenancy. These servers assume a single trusted caller.** There is no
  concept of a principal anywhere: the workspace, the fetch cache, the rate
  limiter, and the approval queue are all global. With two callers, one user's
  files are readable *and executable* by the other, one user's rate limit
  starves everyone, and an approval request carries no indication of who asked
  for it. Do not expose these servers to more than one person without adding
  per-principal isolation first.
- **Transport auth is optional, and off unless you set it.** Set `AUTH_TOKEN`
  and every request must carry `Authorization: Bearer <token>`, compared in
  constant time; the server warns loudly at startup when it is unset. Without
  it, anything that can reach the port gets the full tool surface — for the
  executor, arbitrary code execution under the policy. Binding to loopback is
  the only other control, and it is one typo in a port mapping away from being
  wrong. **Set it before the port leaves loopback.** Note this also closes the
  path where executed code reaches the server's own port over the container's
  loopback.
- **Denial of service against the sandbox itself.** Resource limits protect
  the *host*. A caller can still exhaust the sandbox's own budget and cause
  its own requests to fail.
- **Data already given to it.** Anything written into the workspace or
  passed as an argument is visible to executed code by definition. Do not
  pass secrets. The server scrubs its own environment before spawning, but
  it cannot un-see what a caller hands it.
- **Confidentiality of the audit log against the host.** The log defends
  against tampering by *executed code*, not against anyone with host access.
- **Approval provider trustworthiness.** With `file_queue`, anything able to
  write to the decisions directory can approve a request. Its permissions
  are part of your threat model.

## Approval

Because the executor has no network, approval cannot be a webhook. It moves
over a bind-mounted directory: the server writes a pending request and
blocks until a decision file appears, or until it times out — and **timeout
means deny**. No transport is baked into this project; bridging the queue to
Telegram, Slack, a TUI, or anything else is the job of a separate component.

## Reporting a vulnerability

Open a GitHub issue for anything already public. For an unreported
vulnerability, contact the maintainer directly rather than filing publicly,
and allow reasonable time for a fix before disclosure.

## Verifying the properties yourself

The security claims above are covered by an adversarial test suite rather
than asserted:

```bash
make check          # lint, types, dependency CVEs, static security analysis
make test-security  # adversarial suite against the built container
```

`tests/security/` deliberately attempts each attack — fork bombs, infinite
loops, network access, privilege escalation, audit tampering, SSRF via
redirect. A change that weakens a guarantee should fail a test, not require
someone to notice it in review.
