# approval-broker

A reference implementation of the other half of `approval.provider: file_queue`.

The sandbox writes `pending/<id>.json` and blocks. Something has to show that
to a person and write `decisions/<id>.json` back. Without it, every tool listed
in `approval.required_for` can only ever time out and deny.

This is deliberately a **separate process**, not part of the sandbox image:

- The executor runs with **no network**, so it cannot call Telegram, Slack, or
  anything else. Only a bind-mounted directory crosses that boundary.
- Keeping every transport out here means the sandbox project stays free of
  chat-provider dependencies and remains publishable as-is.

Standard library only, one file, no install step — this component decides
whether dangerous commands run, so it should be readable end to end.

## Use

```bash
# Approve at a terminal
python3 approval_broker.py --queue ./approvals

# Approve from Telegram
export TELEGRAM_BOT_TOKEN=... TELEGRAM_CHAT_ID=...
python3 approval_broker.py --queue ./approvals --adapter telegram
```

`--queue` is the same directory the sandbox has mounted at `/approvals`.

Approving by hand needs no broker at all:

```bash
echo '{"approved":true,"reason":"looks fine"}' > approvals/decisions/<id>.json
```

## Security

**Anything that can write to `decisions/` can approve.** That directory's
permissions are part of the sandbox's threat model. Do not make it group- or
world-writable, and do not put it on a share other users can reach.

**The Telegram adapter honours only the configured `TELEGRAM_CHAT_ID`.**
Callbacks from any other chat are logged and ignored. Without that check, a bot
token alone would be enough for a stranger to approve arbitrary commands — a
bot's username is discoverable, so this is not a theoretical concern.

**Request ids are validated before becoming filenames.** A malformed or
traversing id is dropped rather than resolved.

**Decisions are written atomically** (temporary file, then rename). The sandbox
polls for the decision path, and a half-written file would parse as a denial.

**The detail shown to the approver is truncated** to keep a hostile or merely
enormous command from flooding the notification channel. Approvers see enough
to judge, not necessarily everything.

## Writing another adapter

Subclass `Adapter`. Return a `Decision` from `present()` if you can answer
immediately (like the console); return `None` and yield from `poll()` if the
answer arrives later (like Telegram).

```python
class MyAdapter(Adapter):
    def present(self, request): ...
    def poll(self): ...
```

Whatever the transport, keep two properties: authenticate *who* answered, and
never treat an error or a timeout as approval.
