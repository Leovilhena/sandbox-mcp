# Roadmap

Ordered by value, not by ease. Nothing here is a commitment; it is what the
design points at next and why.

Anything that changes what the sandbox *permits* should arrive with an
adversarial test that fails without it. That rule is the roadmap's real
constraint.

## Next: credential provider (fetch only)

Let `sandbox-fetch` reach authenticated APIs — GitHub, Jira, an internal
service — **without the model ever seeing the token**. Today the only way an
agent uses a credentialed API is for someone to put the credential where the
model can read it, which is strictly worse.

```yaml
credentials:
  provider: env          # none (default) | env | file | command
  bindings:
    - match: "api.github.com"
      header: "Authorization"
      value_env: GITHUB_TOKEN
```

Non-negotiable properties:

- **Fetch only, never exec.** The component holding secrets must not execute
  code, and the component executing code must not hold secrets — the same
  asymmetry as the network split. `scrub_env` already strips every secret
  before spawning, with a test asserting it; that must stay true.
- **Bound per host.** A credential for `api.github.com` is never sent
  anywhere else, and the binding is re-evaluated **after every redirect**.
- **Stripped on cross-host redirect.** Redirects are followed by hand here, so
  this leak is ours to prevent rather than the HTTP library's to handle.
- **Never in the tool schema, never in the audit log, never in an error.** The
  model cannot name a credential, only trigger one by fetching a bound host.

## Also considered

**Pluggable cache** (`memory` default, `disk`, `redis`). The interesting
question is not storage, it is whether a cached page skips re-review — today
it does, and that is documented in `SECURITY.md` rather than solved.

**Pluggable audit sink** (`file` default, `syslog`, `http`) for shipping the
trail off-box, where executed code cannot reach it even in principle.

**Extractor plugins** for PDF and readability-style extraction. Text quality
is the weakest part of generic fetching; `api_routes` fixed the case where a
site publishes JSON, and this covers the case where it does not.

**DNS pinning.** Close the rebind window by pinning the checked address for
the connection while preserving SNI and `Host`. The current guard defends
against redirects, misconfiguration, and hostile content — not a hostile
resolver. Running the fetcher where it has no route to anything internal
remains the stronger control.

**Smaller base image.** `python:3.12-slim` carries 23 HIGH/CRITICAL CVEs with
no upstream fix. None are reachable without code execution inside the sandbox,
which is the sandbox's normal operating assumption — but a distroless or
Alpine base would shrink the surface honestly rather than by argument.

## Explicitly not planned

**A shared workspace between fetch and exec.** Tempting — fetch a page, keep
it out of context, process it with a script — and it would collapse the one
property the whole architecture exists to provide: injected content having no
execution path. If it is ever built it must be an explicit policy opt-in with
its own threat-model section, never a default.

**Per-language executor containers.** Language gating is cheaper as policy
inside one executor, and the container is the boundary regardless.

**A second injection reviewer.** A model reviewing the same already-injected
text can be fooled by the same payload, so redundancy buys less than it looks.

**Caller-settable request headers.** A header the model controls, sent to an
allowlisted host, is an exfiltration channel — the reason `user_agent` is
policy-only.
