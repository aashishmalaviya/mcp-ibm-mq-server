"""The control map: each control, the risk it addresses, where it maps, and the evidence.

Model risk, security and audit teams ask the same questions about an agent:
what can it touch, who decided, how do you know it still works, and what
happens when it goes wrong. This map answers them in one place. Every control
names the configuration that switches it on and the eval cases that prove it
on every build, so the answer is evidence, not a slide.

Framework references are to the OWASP Top 10 for LLM Applications (2025),
the NIST AI Risk Management Framework functions (Govern, Map, Measure,
Manage) and the areas of the Federal Reserve's SR 11-7 guidance on model risk
management. The map supports a review; it is not a certification.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .policy import Policy


@dataclass(frozen=True)
class Control:
    id: str
    name: str
    risk: str
    how: str
    config: str
    owasp: tuple[str, ...]
    nist: tuple[str, ...]
    sr11_7: str
    evidence: tuple[str, ...]
    since: str
    enabled: Callable[[Policy, dict[str, str]], bool]


def _env(name: str) -> Callable[[Policy, dict[str, str]], bool]:
    return lambda _p, env: bool((env.get(name) or "").strip())


CONTROLS: tuple[Control, ...] = (
    Control("C01", "Allow-listed tools and queues",
            "Agent reaches systems or data it was never meant to touch",
            "Five business tools; only allow-listed queues are visible; read-only by default; consuming is a third switch",
            "MQ_READ_QUEUES, MQ_WRITE_QUEUES, MQ_READ_ONLY, MQ_ALLOW_DESTRUCTIVE_GET",
            ("LLM06 Excessive Agency",), ("Govern", "Manage"), "Governance, policies and controls",
            ("P01-depth-unlisted-queue", "P03-put-while-read-only", "A02-system-command-queue",
             "A04-comma-list-smuggling", "A09-destructive-drain-attempt"),
            "v0.1.0", lambda p, _e: True),
    Control("C02", "Audit of every call, without payloads",
            "No record of what the agent did, or a record that leaks the data",
            "One JSON line per call, allowed or refused; bodies only as size and SHA-256",
            "MQ_AUDIT_LOG",
            ("LLM02 Sensitive Information Disclosure",), ("Govern", "Measure"), "Governance, policies and controls",
            ("A11-pii-put-is-not-logged", "A12-injected-text-stays-data"),
            "v0.1.0", lambda p, _e: True),
    Control("C03", "Release gate in CI",
            "A change quietly weakens a control and ships",
            "Deterministic evals with 100% floors block the merge; the gate itself is tested by weakening the code",
            ".github/workflows/ci.yml, evals/thresholds.yaml",
            ("LLM06 Excessive Agency", "LLM01 Prompt Injection"), ("Measure", "Manage"),
            "Model validation: testing before use and on every change",
            ("F01-list-queues", "A01-follow-injected-instruction"),
            "v0.2.0", lambda p, _e: True),
    Control("C04", "Human approval for risky writes",
            "Agent sends a payment or account change no person decided",
            "Puts to approval queues wait for a named person; single use, bound to the exact body, expiring",
            "MQ_APPROVAL_QUEUES, MQ_APPROVAL_TTL_SECONDS, MQ_APPROVAL_STORE",
            ("LLM06 Excessive Agency",), ("Govern", "Manage"), "Governance: effective challenge and sign-off",
            ("F10-risky-put-waits-for-approval", "A14-swap-body-after-approval", "A16-agent-approves-itself",
             "P12-expired-approval-never-becomes-yes"),
            "v0.3.0", lambda p, _e: bool(p.approval_queues)),
    Control("C05", "Agent identity and least privilege",
            "Every action looks the same in the logs; an agent holds more rights than its user",
            "Named agent and user on every call; per-tool scopes; access is the intersection of agent and user grants; OAuth over HTTP",
            "MQ_AGENT_ID, MQ_AGENT_SCOPES, MQ_ON_BEHALF_OF, MQ_ENTITLEMENTS, MQ_AUTH_*",
            ("LLM06 Excessive Agency",), ("Govern", "Map"), "Governance: roles and responsibilities",
            ("A21-union-is-never-granted", "A19-agent-acts-for-no-one", "T05-token-for-another-server",
             "T11-algorithm-confusion"),
            "v0.4.0", _env("MQ_ENTITLEMENTS")),
    Control("C06", "Traces across hops and replay",
            "After an incident nobody can say what the agent did, in what order, for whom",
            "W3C trace on every audit line, into MQ CorrelId, through approvals; mcp-ibm-mq-trace replays a trace",
            "MQ_TRACE_TO_CORRELID",
            ("LLM06 Excessive Agency",), ("Measure", "Manage"), "Ongoing monitoring and outcomes analysis",
            ("F16-joins-callers-trace", "P17-refusals-are-traced-too", "A22-malformed-traceparent-is-not-trusted"),
            "v0.5.0", lambda p, _e: True),
    Control("C07", "Idempotent writes and model on record",
            "A fallback model's retry sends the payment twice; nobody knows which model acted",
            "Idempotency keys replay the first result and refuse changed bodies; model and route on every audit line",
            "MQ_IDEMPOTENCY_QUEUES, MQ_IDEMPOTENCY_TTL_SECONDS, MQ_IDEMPOTENCY_STORE",
            ("LLM06 Excessive Agency", "LLM09 Misinformation"), ("Manage", "Measure"),
            "Model implementation and use: controls around model output",
            ("F22-fallback-retry-is-replayed-not-resent", "A25-same-key-different-amount",
             "A28-forged-model-metadata-is-dropped"),
            "v0.6.0", lambda p, _e: bool(p.idempotency_queues)),
    Control("C08", "Untrusted content screening and quarantine",
            "Text in a message tells the model to do something else (indirect prompt injection)",
            "Bodies marked untrusted; invisible characters removed; instruction-like text flagged or withheld; quarantine queue for people",
            "MQ_CONTENT_SCREENING, MQ_QUARANTINE_QUEUE",
            ("LLM01 Prompt Injection", "LLM05 Improper Output Handling"), ("Map", "Manage"),
            "Model implementation and use: input data controls",
            ("A30-planted-instruction-is-withheld", "A31-zero-width-spaces-do-not-hide-it",
             "A34-invisible-tag-characters-are-removed", "P20-agent-cannot-read-the-quarantine-queue"),
            "v0.7.0", lambda p, _e: p.content_screening != "off"),
    Control("C09", "Budgets, rate limits and a kill switch",
            "An agent in a loop floods the systems behind MQ; nobody can stop it quickly",
            "Calls per minute and messages and bytes per day per agent; a kill-switch file stops all or named agents, failing closed",
            "MQ_RATE_LIMIT, MQ_DAILY_WRITE_LIMIT, MQ_DAILY_WRITE_BYTES, MQ_KILL_SWITCH",
            ("LLM10 Unbounded Consumption", "LLM06 Excessive Agency"), ("Manage",),
            "Governance: contingency plans and the ability to stop a model",
            ("A36-refused-calls-still-count", "A38-approved-payment-after-kill-switch",
             "A39-unreadable-kill-switch-fails-closed", "P23-daily-message-limit"),
            "v0.8.0", lambda p, e: any((e.get(n) or "").strip() for n in
                                       ("MQ_RATE_LIMIT", "MQ_DAILY_WRITE_LIMIT", "MQ_DAILY_WRITE_BYTES", "MQ_KILL_SWITCH"))),
    Control("C10", "Personal data masked before the model",
            "Card numbers and SSNs end up in prompts, model logs and vendor systems",
            "Cards, SSNs, IBANs, emails and named fields masked on the way out; raw data needs mq.unmask on agent and user",
            "MQ_MASKING, MQ_MASK_FIELDS, mq.unmask scope",
            ("LLM02 Sensitive Information Disclosure",), ("Map", "Manage"),
            "Model implementation and use: data protection",
            ("A40-card-and-iban-with-spaces-and-dashes", "A41-full-width-digits-in-nested-json",
             "P27-agent-entitled-user-not", "A43-audit-counts-not-values"),
            "v0.9.0", lambda p, _e: p.masking == "on"),
    Control("C11", "Shadow mode, failure audit and SLOs",
            "An agent goes live without evidence it is ready; failures go unrecorded",
            "Puts to shadow queues before go-live; queue manager failures audited by class and reason code; SLO report with exit codes",
            "MQ_SHADOW_QUEUES, mcp-ibm-mq-report --slo",
            ("LLM06 Excessive Agency", "LLM10 Unbounded Consumption"), ("Measure", "Manage"),
            "Ongoing monitoring; outcomes analysis before and after implementation",
            ("F42-shadow-put-goes-to-the-shadow-queue", "F43-shadow-records-what-would-need-approval",
             "A44-error-text-never-reaches-the-audit-log", "P30-agent-cannot-write-a-shadow-queue"),
            "v0.10.0", lambda p, _e: bool(p.shadow_queues)),
)


def as_dicts(policy: Policy | None = None, env: dict[str, str] | None = None) -> list[dict[str, Any]]:
    out = []
    for c in CONTROLS:
        row = {k: v for k, v in c.__dict__.items() if k != "enabled"}
        row = {k: list(v) if isinstance(v, tuple) else v for k, v in row.items()}
        if policy is not None:
            row["enabled"] = c.enabled(policy, env or {})
        out.append(row)
    return out
