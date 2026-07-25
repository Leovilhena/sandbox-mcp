#!/usr/bin/env python3
"""Bridge the sandbox's approval queue to a human.

The sandbox writes `pending/<id>.json` and blocks; something has to show that
to a person and write `decisions/<id>.json` back. This is that something --
deliberately a *separate* process, so no chat transport is ever compiled into
the sandbox image.

Standard library only, single file, no install step: this component decides
whether dangerous commands run, so it should be readable end to end in one
sitting.

    python3 approval_broker.py --queue ./approvals            # console
    python3 approval_broker.py --queue ./approvals --adapter telegram

Security notes, all of which matter more than the code:

* **Anything that can write to `decisions/` can approve.** This process's file
  permissions are part of the sandbox's threat model, not an afterthought.
* Telegram messages are honoured **only** from the configured chat id.
  Without that check, anyone who discovers the bot could approve.
* Request ids are validated before being used to build a path; a malformed id
  is dropped rather than resolved.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

POLL_SECONDS = 1.0
DETAIL_LIMIT = 1500
_VALID_ID = re.compile(r"\A[0-9a-fA-F]{8,64}\Z")


@dataclass(frozen=True)
class Request:
    request_id: str
    tool: str
    summary: str
    detail: str

    @classmethod
    def from_file(cls, path: Path) -> Request | None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(data, dict):
            return None
        request_id = str(data.get("request_id", ""))
        # The id becomes a filename. Validate it rather than trusting that the
        # only writer is the sandbox.
        if not _VALID_ID.match(request_id):
            log(f"ignoring request with malformed id: {request_id!r}")
            return None
        return cls(
            request_id=request_id,
            tool=str(data.get("tool", "?")),
            summary=str(data.get("summary", "")),
            detail=str(data.get("detail", ""))[:DETAIL_LIMIT],
        )

    def describe(self) -> str:
        return f"[{self.tool}] {self.summary}\n\n{self.detail}"


@dataclass(frozen=True)
class Decision:
    approved: bool
    reason: str


def log(message: str) -> None:
    print(f"[broker] {message}", file=sys.stderr, flush=True)


class Adapter(ABC):
    @abstractmethod
    def present(self, request: Request) -> Decision | None:
        """Show the request. Return a Decision if answered synchronously."""

    def poll(self) -> Iterator[tuple[str, Decision]]:
        """Yield decisions that arrived out of band."""
        return iter(())


class ConsoleAdapter(Adapter):
    def present(self, request: Request) -> Decision | None:
        print("\n" + "=" * 60)
        print(request.describe())
        print("=" * 60)
        try:
            answer = input("Approve? [y/N] ").strip().lower()
        except EOFError:
            return Decision(False, "no console available")
        approved = answer in {"y", "yes"}
        return Decision(approved, "approved at console" if approved else "denied at console")


class TelegramAdapter(Adapter):
    """Sends an inline keyboard and watches for the button press.

    Only the configured chat is honoured -- an approval is an authorisation
    decision, and a bot token alone must not be enough to make one.
    """

    def __init__(self, token: str, chat_id: str) -> None:
        self._base = f"https://api.telegram.org/bot{token}"
        self._chat_id = str(chat_id)
        self._offset = 0

    def _call(self, method: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        data = json.dumps(payload).encode()
        req = urllib.request.Request(  # noqa: S310 - fixed https api.telegram.org base
            f"{self._base}/{method}",
            data=data,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as response:  # noqa: S310
                body = json.loads(response.read().decode())
        except (urllib.error.URLError, json.JSONDecodeError, TimeoutError) as exc:
            log(f"telegram {method} failed: {exc}")
            return None
        return body if isinstance(body, dict) else None

    def present(self, request: Request) -> Decision | None:
        self._call(
            "sendMessage",
            {
                "chat_id": self._chat_id,
                "text": f"🔐 Sandbox approval requested\n\n{request.describe()}",
                "reply_markup": {
                    "inline_keyboard": [
                        [
                            {"text": "✅ Approve", "callback_data": f"a:{request.request_id}"},
                            {"text": "⛔ Deny", "callback_data": f"d:{request.request_id}"},
                        ]
                    ]
                },
            },
        )
        return None

    def poll(self) -> Iterator[tuple[str, Decision]]:
        body = self._call(
            "getUpdates",
            {"offset": self._offset, "timeout": 0, "allowed_updates": ["callback_query"]},
        )
        if body is None or not body.get("ok"):
            return
        for update in body.get("result", []):
            self._offset = max(self._offset, int(update.get("update_id", 0)) + 1)
            query = update.get("callback_query")
            if not isinstance(query, dict):
                continue
            answered = self._interpret(query)
            if answered is not None:
                yield answered

    def _interpret(self, query: dict[str, Any]) -> tuple[str, Decision] | None:
        chat = str(((query.get("message") or {}).get("chat") or {}).get("id", ""))
        if chat != self._chat_id:
            # The decisive authorisation check: a stranger who finds the bot
            # must not be able to approve anything.
            log(f"ignoring callback from unauthorised chat {chat!r}")
            return None
        verdict, _, request_id = str(query.get("data", "")).partition(":")
        if verdict not in {"a", "d"} or not _VALID_ID.match(request_id):
            return None
        approved = verdict == "a"
        self._call("answerCallbackQuery", {"callback_query_id": query.get("id")})
        self._call(
            "sendMessage",
            {"chat_id": self._chat_id, "text": ("✅ Approved" if approved else "⛔ Denied")},
        )
        return request_id, Decision(
            approved, "approved via telegram" if approved else "denied via telegram"
        )


class Broker:
    def __init__(self, queue: Path, adapter: Adapter) -> None:
        self._pending = queue / "pending"
        self._decisions = queue / "decisions"
        self._adapter = adapter
        self._seen: set[str] = set()

    def run(self) -> None:
        self._decisions.mkdir(parents=True, exist_ok=True)
        self._pending.mkdir(parents=True, exist_ok=True)
        log(f"watching {self._pending}")
        while True:
            self._scan()
            self._collect()
            time.sleep(POLL_SECONDS)

    def _scan(self) -> None:
        live = set()
        for path in sorted(self._pending.glob("*.json")):
            request = Request.from_file(path)
            if request is None:
                continue
            live.add(request.request_id)
            if request.request_id in self._seen:
                continue
            self._seen.add(request.request_id)
            log(f"new request {request.request_id} ({request.tool})")
            decision = self._adapter.present(request)
            if decision is not None:
                self._write(request.request_id, decision)
        # A request whose pending file vanished timed out in the sandbox; drop
        # it so a later request reusing the id would still be presented.
        self._seen &= live

    def _collect(self) -> None:
        for request_id, decision in self._adapter.poll():
            self._write(request_id, decision)

    def _write(self, request_id: str, decision: Decision) -> None:
        if not _VALID_ID.match(request_id):
            return
        target = self._decisions / f"{request_id}.json"
        payload = json.dumps({"approved": decision.approved, "reason": decision.reason})
        # Written via a temporary file and renamed: the sandbox polls for this
        # path, and a half-written file would parse as a denial.
        temporary = target.with_suffix(".tmp")
        temporary.write_text(payload, encoding="utf-8")
        temporary.replace(target)
        log(f"{'approved' if decision.approved else 'denied'} {request_id}")


def build_adapter(name: str) -> Adapter:
    if name == "console":
        return ConsoleAdapter()
    if name == "telegram":
        token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
        chat_id = os.environ.get("TELEGRAM_CHAT_ID", "")
        if not token or not chat_id:
            raise SystemExit("telegram adapter needs TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID")
        return TelegramAdapter(token, chat_id)
    raise SystemExit(f"unknown adapter: {name}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--queue", type=Path, required=True, help="the approvals directory")
    parser.add_argument("--adapter", default="console", choices=["console", "telegram"])
    args = parser.parse_args()
    try:
        Broker(args.queue, build_adapter(args.adapter)).run()
    except KeyboardInterrupt:
        log("stopped")


if __name__ == "__main__":
    main()
