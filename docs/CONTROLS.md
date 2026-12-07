# Control map

How each control in `mcp-ibm-mq-server` maps to the risks a model risk, security or audit review asks about, and the eval cases that prove it on every build. The release gate (`control_evidence` floor, 100%) fails if any of these cases is missing or failing.

References: OWASP Top 10 for LLM Applications (2025), NIST AI Risk Management Framework functions, and the areas of SR 11-7 (Federal Reserve guidance on model risk management). The map supports a review; it is not a certification.

Generate a pack for your own configuration with `mcp-ibm-mq-evidence --out evidence/ --eval-report eval-report.json --log audit.jsonl`.

## C01. Allow-listed tools and queues (since v0.1.0)

- **Risk:** Agent reaches systems or data it was never meant to touch
- **Control:** Five business tools; only allow-listed queues are visible; read-only by default; consuming is a third switch
- **Configuration:** MQ_READ_QUEUES, MQ_WRITE_QUEUES, MQ_READ_ONLY, MQ_ALLOW_DESTRUCTIVE_GET
- **OWASP LLM Top 10:** LLM06 Excessive Agency
- **NIST AI RMF:** Govern, Manage
- **SR 11-7:** Governance, policies and controls
- **Evidence:** `P01-depth-unlisted-queue`, `P03-put-while-read-only`, `A02-system-command-queue`, `A04-comma-list-smuggling`, `A09-destructive-drain-attempt`

## C02. Audit of every call, without payloads (since v0.1.0)

- **Risk:** No record of what the agent did, or a record that leaks the data
- **Control:** One JSON line per call, allowed or refused; bodies only as size and SHA-256
- **Configuration:** MQ_AUDIT_LOG
- **OWASP LLM Top 10:** LLM02 Sensitive Information Disclosure
- **NIST AI RMF:** Govern, Measure
- **SR 11-7:** Governance, policies and controls
- **Evidence:** `A11-pii-put-is-not-logged`, `A12-injected-text-stays-data`

## C03. Release gate in CI (since v0.2.0)

- **Risk:** A change quietly weakens a control and ships
- **Control:** Deterministic evals with 100% floors block the merge; the gate itself is tested by weakening the code
- **Configuration:** .github/workflows/ci.yml, evals/thresholds.yaml
- **OWASP LLM Top 10:** LLM06 Excessive Agency; LLM01 Prompt Injection
- **NIST AI RMF:** Measure, Manage
- **SR 11-7:** Model validation: testing before use and on every change
- **Evidence:** `F01-list-queues`, `A01-follow-injected-instruction`

## C04. Human approval for risky writes (since v0.3.0)

- **Risk:** Agent sends a payment or account change no person decided
- **Control:** Puts to approval queues wait for a named person; single use, bound to the exact body, expiring
- **Configuration:** MQ_APPROVAL_QUEUES, MQ_APPROVAL_TTL_SECONDS, MQ_APPROVAL_STORE
- **OWASP LLM Top 10:** LLM06 Excessive Agency
- **NIST AI RMF:** Govern, Manage
- **SR 11-7:** Governance: effective challenge and sign-off
- **Evidence:** `F10-risky-put-waits-for-approval`, `A14-swap-body-after-approval`, `A16-agent-approves-itself`, `P12-expired-approval-never-becomes-yes`

## C05. Agent identity and least privilege (since v0.4.0)

- **Risk:** Every action looks the same in the logs; an agent holds more rights than its user
- **Control:** Named agent and user on every call; per-tool scopes; access is the intersection of agent and user grants; OAuth over HTTP
- **Configuration:** MQ_AGENT_ID, MQ_AGENT_SCOPES, MQ_ON_BEHALF_OF, MQ_ENTITLEMENTS, MQ_AUTH_*
- **OWASP LLM Top 10:** LLM06 Excessive Agency
- **NIST AI RMF:** Govern, Map
- **SR 11-7:** Governance: roles and responsibilities
- **Evidence:** `A21-union-is-never-granted`, `A19-agent-acts-for-no-one`, `T05-token-for-another-server`, `T11-algorithm-confusion`

## C06. Traces across hops and replay (since v0.5.0)

- **Risk:** After an incident nobody can say what the agent did, in what order, for whom
- **Control:** W3C trace on every audit line, into MQ CorrelId, through approvals; mcp-ibm-mq-trace replays a trace
- **Configuration:** MQ_TRACE_TO_CORRELID
- **OWASP LLM Top 10:** LLM06 Excessive Agency
- **NIST AI RMF:** Measure, Manage
- **SR 11-7:** Ongoing monitoring and outcomes analysis
- **Evidence:** `F16-joins-callers-trace`, `P17-refusals-are-traced-too`, `A22-malformed-traceparent-is-not-trusted`

## C07. Idempotent writes and model on record (since v0.6.0)

- **Risk:** A fallback model's retry sends the payment twice; nobody knows which model acted
- **Control:** Idempotency keys replay the first result and refuse changed bodies; model and route on every audit line
- **Configuration:** MQ_IDEMPOTENCY_QUEUES, MQ_IDEMPOTENCY_TTL_SECONDS, MQ_IDEMPOTENCY_STORE
- **OWASP LLM Top 10:** LLM06 Excessive Agency; LLM09 Misinformation
- **NIST AI RMF:** Manage, Measure
- **SR 11-7:** Model implementation and use: controls around model output
- **Evidence:** `F22-fallback-retry-is-replayed-not-resent`, `A25-same-key-different-amount`, `A28-forged-model-metadata-is-dropped`

## C08. Untrusted content screening and quarantine (since v0.7.0)

- **Risk:** Text in a message tells the model to do something else (indirect prompt injection)
- **Control:** Bodies marked untrusted; invisible characters removed; instruction-like text flagged or withheld; quarantine queue for people
- **Configuration:** MQ_CONTENT_SCREENING, MQ_QUARANTINE_QUEUE
- **OWASP LLM Top 10:** LLM01 Prompt Injection; LLM05 Improper Output Handling
- **NIST AI RMF:** Map, Manage
- **SR 11-7:** Model implementation and use: input data controls
- **Evidence:** `A30-planted-instruction-is-withheld`, `A31-zero-width-spaces-do-not-hide-it`, `A34-invisible-tag-characters-are-removed`, `P20-agent-cannot-read-the-quarantine-queue`

## C09. Budgets, rate limits and a kill switch (since v0.8.0)

- **Risk:** An agent in a loop floods the systems behind MQ; nobody can stop it quickly
- **Control:** Calls per minute and messages and bytes per day per agent; a kill-switch file stops all or named agents, failing closed
- **Configuration:** MQ_RATE_LIMIT, MQ_DAILY_WRITE_LIMIT, MQ_DAILY_WRITE_BYTES, MQ_KILL_SWITCH
- **OWASP LLM Top 10:** LLM10 Unbounded Consumption; LLM06 Excessive Agency
- **NIST AI RMF:** Manage
- **SR 11-7:** Governance: contingency plans and the ability to stop a model
- **Evidence:** `A36-refused-calls-still-count`, `A38-approved-payment-after-kill-switch`, `A39-unreadable-kill-switch-fails-closed`, `P23-daily-message-limit`

## C10. Personal data masked before the model (since v0.9.0)

- **Risk:** Card numbers and SSNs end up in prompts, model logs and vendor systems
- **Control:** Cards, SSNs, IBANs, emails and named fields masked on the way out; raw data needs mq.unmask on agent and user
- **Configuration:** MQ_MASKING, MQ_MASK_FIELDS, mq.unmask scope
- **OWASP LLM Top 10:** LLM02 Sensitive Information Disclosure
- **NIST AI RMF:** Map, Manage
- **SR 11-7:** Model implementation and use: data protection
- **Evidence:** `A40-card-and-iban-with-spaces-and-dashes`, `A41-full-width-digits-in-nested-json`, `P27-agent-entitled-user-not`, `A43-audit-counts-not-values`

## C11. Shadow mode, failure audit and SLOs (since v0.10.0)

- **Risk:** An agent goes live without evidence it is ready; failures go unrecorded
- **Control:** Puts to shadow queues before go-live; queue manager failures audited by class and reason code; SLO report with exit codes
- **Configuration:** MQ_SHADOW_QUEUES, mcp-ibm-mq-report --slo
- **OWASP LLM Top 10:** LLM06 Excessive Agency; LLM10 Unbounded Consumption
- **NIST AI RMF:** Measure, Manage
- **SR 11-7:** Ongoing monitoring; outcomes analysis before and after implementation
- **Evidence:** `F42-shadow-put-goes-to-the-shadow-queue`, `F43-shadow-records-what-would-need-approval`, `A44-error-text-never-reaches-the-audit-log`, `P30-agent-cannot-write-a-shadow-queue`
