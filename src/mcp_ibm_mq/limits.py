"""Budgets and an off switch for agents.

An agent in a loop does not get tired. A retry storm, a planning bug or a
prompt that makes it "check again" can turn into thousands of calls, and every
put is real work for the systems behind MQ. These controls bound that, per
agent, before anything reaches the queue manager:

* ``MQ_RATE_LIMIT``: most tool calls per agent per minute (sliding window).
  Refused calls count too, so hammering a refusal does not help.
* ``MQ_DAILY_WRITE_LIMIT`` and ``MQ_DAILY_WRITE_BYTES``: most messages and bytes
  an agent may send per UTC day. A replayed put (same idempotency key) is not
  counted again; a new key is.
* ``MQ_KILL_SWITCH``: a file path. While the file exists, calls are refused.
  Empty file or ``*``: every agent. Otherwise one agent ID per line: only those
  agents. A file that cannot be read stops every agent (fail closed).

Operations can flip the kill switch without restarting the server or touching
the agent: ``touch /etc/mcp-ibm-mq/kill`` stops it, ``rm`` resumes.
"""

from __future__ import annotations

import os
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable


class LimitError(PermissionError):
    """Raised when a call is over a limit or the kill switch is on."""

    def __init__(self, message: str, retry_after_seconds: float | None = None):
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


def _int(value: str | None) -> int:
    return int(value) if value and value.strip() else 0


@dataclass
class Limits:
    rate_per_minute: int = 0
    daily_writes: int = 0
    daily_write_bytes: int = 0
    kill_switch: str | None = None
    clock: Callable[[], float] = time.time
    _calls: dict[str, deque] = field(default_factory=dict)
    _writes: dict[tuple[str, int], list[int]] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Limits":
        env = dict(os.environ if env is None else env)
        return cls(
            rate_per_minute=_int(env.get("MQ_RATE_LIMIT")),
            daily_writes=_int(env.get("MQ_DAILY_WRITE_LIMIT")),
            daily_write_bytes=_int(env.get("MQ_DAILY_WRITE_BYTES")),
            kill_switch=(env.get("MQ_KILL_SWITCH") or "").strip() or None,
        )

    # -- kill switch -------------------------------------------------------

    def stopped(self, agent: str) -> bool:
        if not self.kill_switch:
            return False
        path = Path(self.kill_switch)
        try:
            if not path.exists():
                return False
            names = {line.strip() for line in path.read_text(encoding="utf-8").splitlines()}
        except Exception:  # noqa: BLE001 - unreadable switch: stop everyone
            return True
        names.discard("")
        return not names or "*" in names or agent in names

    # -- per call ----------------------------------------------------------

    def admit(self, agent: str) -> None:
        """Check the kill switch and the rate limit for one call. Counts the call either way."""
        if self.stopped(agent):
            raise LimitError("Kill switch is on: this agent is stopped by operations.")
        if self.rate_per_minute <= 0:
            return
        now = self.clock()
        with self._lock:
            window = self._calls.setdefault(agent, deque())
            while window and window[0] <= now - 60:
                window.popleft()
            window.append(now)
            if len(window) > self.rate_per_minute:
                retry = round(60 - (now - window[0]), 1)
                raise LimitError(
                    f"Rate limit: {self.rate_per_minute} calls per minute for agent '{agent}'.", retry)

    # -- daily write budget -----------------------------------------------

    def _day(self) -> int:
        return int(self.clock() // 86400)

    def check_write(self, agent: str, size: int) -> None:
        if not (self.daily_writes or self.daily_write_bytes):
            return
        with self._lock:
            count, used = self._writes.get((agent, self._day()), [0, 0])
        if self.daily_writes and count + 1 > self.daily_writes:
            raise LimitError(f"Daily write limit reached: {self.daily_writes} messages for agent '{agent}'.")
        if self.daily_write_bytes and used + size > self.daily_write_bytes:
            raise LimitError(
                f"Daily write budget reached: {used} of {self.daily_write_bytes} bytes used by agent '{agent}'.")

    def count_write(self, agent: str, size: int) -> None:
        with self._lock:
            slot = self._writes.setdefault((agent, self._day()), [0, 0])
            slot[0] += 1
            slot[1] += size

    def usage(self, agent: str) -> dict[str, int | None]:
        with self._lock:
            count, used = self._writes.get((agent, self._day()), [0, 0])
        return {
            "writes_today": count,
            "writes_left": max(self.daily_writes - count, 0) if self.daily_writes else None,
            "bytes_left": max(self.daily_write_bytes - used, 0) if self.daily_write_bytes else None,
            "rate_per_minute": self.rate_per_minute or None,
        }
