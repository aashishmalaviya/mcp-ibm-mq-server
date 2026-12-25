"""Governance policy: which queues an agent may touch, and how.

Everything is deny-by-default. An agent can only see queues that are
explicitly allow-listed, can only write when the server is not read-only
and the queue is on the write list, and can only consume (destructive get)
when that is switched on separately.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field


class PolicyError(PermissionError):
    """Raised when an agent asks for something the policy does not allow."""


def _split(value: str | None) -> frozenset[str]:
    if not value:
        return frozenset()
    return frozenset(q.strip() for q in value.split(",") if q.strip())


def _mode(value: str | None) -> str:
    from .content import mode_from

    return mode_from(value)


def _masking(value: str | None) -> str:
    from .masking import mode_from

    return mode_from(value)


def _fields(value: str | None) -> frozenset[str]:
    from .masking import fields_from

    return fields_from(value)


def _pairs(value: str | None) -> dict[str, str]:
    """Parse "A=A.SHADOW,B=B.SHADOW" into a mapping."""
    out: dict[str, str] = {}
    for item in (value or "").split(","):
        if "=" in item:
            src, dst = (part.strip() for part in item.split("=", 1))
            if src and dst:
                out[src] = dst
    return out


def _flag(value: str | None, default: bool) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Policy:
    read_queues: frozenset[str] = field(default_factory=frozenset)
    write_queues: frozenset[str] = field(default_factory=frozenset)
    read_only: bool = True
    allow_destructive_get: bool = False
    max_message_bytes: int = 64 * 1024
    max_browse: int = 20
    approval_queues: frozenset[str] = field(default_factory=frozenset)
    approval_ttl_seconds: int = 3600
    trace_to_correlid: bool = False
    idempotency_queues: frozenset[str] = field(default_factory=frozenset)
    content_screening: str = "off"
    quarantine_queue: str | None = None
    masking: str = "off"
    shadow_queues: dict[str, str] = field(default_factory=dict)
    mask_fields: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Policy":
        env = dict(os.environ if env is None else env)
        return cls(
            read_queues=_split(env.get("MQ_READ_QUEUES")),
            write_queues=_split(env.get("MQ_WRITE_QUEUES")),
            read_only=_flag(env.get("MQ_READ_ONLY"), True),
            allow_destructive_get=_flag(env.get("MQ_ALLOW_DESTRUCTIVE_GET"), False),
            max_message_bytes=int(env.get("MQ_MAX_MESSAGE_BYTES") or 64 * 1024),
            max_browse=int(env.get("MQ_MAX_BROWSE") or 20),
            approval_queues=_split(env.get("MQ_APPROVAL_QUEUES")),
            approval_ttl_seconds=int(env.get("MQ_APPROVAL_TTL_SECONDS") or 3600),
            trace_to_correlid=_flag(env.get("MQ_TRACE_TO_CORRELID"), False),
            idempotency_queues=_split(env.get("MQ_IDEMPOTENCY_QUEUES")),
            content_screening=_mode(env.get("MQ_CONTENT_SCREENING")),
            quarantine_queue=(env.get("MQ_QUARANTINE_QUEUE") or "").strip() or None,
            masking=_masking(env.get("MQ_MASKING")),
            mask_fields=_fields(env.get("MQ_MASK_FIELDS")),
            shadow_queues=_pairs(env.get("MQ_SHADOW_QUEUES")),
        )

    # -- checks -----------------------------------------------------------

    def visible_queues(self) -> list[str]:
        return sorted(self.read_queues | self.write_queues)

    def _check_not_shadow(self, queue: str) -> None:
        if queue in self.shadow_queues.values():
            raise PolicyError(f"Queue '{queue}' is a shadow queue; it is not for agents to read or write.")

    def shadow_target(self, queue: str) -> str | None:
        return self.shadow_queues.get(queue)

    def check_read(self, queue: str) -> None:
        self._check_not_shadow(queue)
        if self.quarantine_queue and queue == self.quarantine_queue:
            raise PolicyError(f"Queue '{queue}' is the quarantine queue; only people review it.")
        if queue not in self.read_queues:
            raise PolicyError(f"Queue '{queue}' is not on the read allow-list.")

    def check_write(self, queue: str, body: bytes) -> None:
        if self.read_only:
            raise PolicyError("Server is read-only (MQ_READ_ONLY=true); writes are disabled.")
        self._check_not_shadow(queue)
        if self.quarantine_queue and queue == self.quarantine_queue:
            raise PolicyError(f"Queue '{queue}' is the quarantine queue; agents cannot write to it.")
        if queue not in self.write_queues:
            raise PolicyError(f"Queue '{queue}' is not on the write allow-list.")
        if len(body) > self.max_message_bytes:
            raise PolicyError(
                f"Message is {len(body)} bytes; limit is {self.max_message_bytes}."
            )

    def check_destructive_get(self, queue: str) -> None:
        self.check_read(queue)
        if self.read_only or not self.allow_destructive_get:
            raise PolicyError(
                "Destructive get is disabled; use browse_messages, or set "
                "MQ_READ_ONLY=false and MQ_ALLOW_DESTRUCTIVE_GET=true."
            )

    def check_idempotency_key(self, queue: str, key: str | None) -> None:
        if queue in self.idempotency_queues and not key:
            raise PolicyError(
                f"Queue '{queue}' requires an idempotency_key so a retry cannot send the message twice."
            )

    def needs_approval(self, queue: str) -> bool:
        return queue in self.approval_queues

    def clamp_browse(self, requested: int) -> int:
        return max(1, min(int(requested), self.max_browse))
