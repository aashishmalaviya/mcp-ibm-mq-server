"""Idempotent writes: a retried put is answered, not sent twice.

Model routing and fallback make retries normal. When the primary model times
out after it called ``put_message``, the fallback model often repeats the same
call. Without protection the payment, order or claim goes to MQ twice.

The agent passes an ``idempotency_key`` with a put. The server remembers, per
agent and queue, the key, the SHA-256 of the body and the message ID it sent:

* same key, same body, within the window: the original message ID comes back
  with ``replayed: true`` and nothing new is sent;
* same key, different body: refused, because a retry must never change what
  is sent under a key that was already used;
* after the window (``MQ_IDEMPOTENCY_TTL_SECONDS``) the key is forgotten.

Queues on ``MQ_IDEMPOTENCY_QUEUES`` refuse puts that come without a key.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

_KEY = re.compile(r"^[A-Za-z0-9._:\-]{1,128}$")


class IdempotencyError(PermissionError):
    """Raised when an idempotency key is invalid or reused for a different body."""


def check_key(key: str) -> None:
    if not isinstance(key, str) or not _KEY.match(key):
        raise IdempotencyError(
            "idempotency_key must be 1-128 characters: letters, digits, '.', '_', ':' or '-'."
        )


class IdempotencyStore:
    """Keys of recent puts, in memory or in a JSON file (MQ_IDEMPOTENCY_STORE)."""

    def __init__(self, path: str | None = None, ttl_seconds: int = 86400,
                 clock: Callable[[], float] = time.time):
        self.path = Path(path) if path else None
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        self._lock = threading.Lock()
        self._mem: dict[str, dict[str, Any]] = {}

    @classmethod
    def from_env(cls) -> "IdempotencyStore":
        return cls(os.environ.get("MQ_IDEMPOTENCY_STORE") or None,
                   int(os.environ.get("MQ_IDEMPOTENCY_TTL_SECONDS") or 86400))

    def _load(self) -> dict[str, dict[str, Any]]:
        if self.path is None:
            return self._mem
        if not self.path.exists():
            return {}
        return json.loads(self.path.read_text(encoding="utf-8") or "{}")

    def _save(self, data: dict[str, dict[str, Any]]) -> None:
        if self.path is None:
            self._mem = data
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".idempotency-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
        os.replace(tmp, self.path)

    @staticmethod
    def _slot(agent: str, queue: str, key: str) -> str:
        return f"{agent}\x1f{queue}\x1f{key}"

    def lookup(self, *, agent: str, queue: str, key: str, sha256: str) -> dict[str, Any] | None:
        """Return the earlier put for this key, None if the key is new, or raise on a body mismatch."""
        check_key(key)
        with self._lock:
            data = self._load()
            now = self.clock()
            data = {k: v for k, v in data.items() if v["expires_at"] > now}
            self._save(data)
            entry = data.get(self._slot(agent, queue, key))
        if entry is None:
            return None
        if entry["sha256"] != sha256:
            raise IdempotencyError(
                f"idempotency_key '{key}' was already used for a different message on '{queue}'; "
                "a retry must send the same body."
            )
        return entry

    def remember(self, *, agent: str, queue: str, key: str, sha256: str, msg_id: str,
                 trace_id: str | None) -> None:
        with self._lock:
            data = self._load()
            now = self.clock()
            data[self._slot(agent, queue, key)] = {
                "sha256": sha256, "msg_id": msg_id, "trace_id": trace_id,
                "created_at": now, "expires_at": now + self.ttl_seconds,
            }
            self._save(data)
