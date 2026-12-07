# Changelog

## v1.0.0: control map and evidence pack

Companion to *Integration to Intelligence* issue 11, "What your model risk team will ask".

- `docs/CONTROLS.md` and `mcp_ibm_mq.controls`: 11 controls, each with the risk, how it is enforced, its configuration, OWASP Top 10 for LLM Applications (2025), NIST AI RMF and SR 11-7 references, and the eval cases that prove it
- `mcp-ibm-mq-evidence`: writes `EVIDENCE.md`, `evidence.json` and `manifest.sha256` for the live configuration (secrets shown only as set or not), with graded findings; `--strict` exits 1 on high findings
- New release-gate floor `control_evidence` (100%): every control's eval cases must exist and pass; gate test for a control whose case was removed
- CI builds an evidence pack on every pull request
- Stability: tool names and arguments, configuration variables and audit fields are stable from 1.0.0; changes stay additive until 2.0.0
- `mcp_ibm_mq.__version__` now matches the package version

## v0.10.0: running agents in production

Companion to *Integration to Intelligence* issue 10, "Running agents in production".

- `MQ_SHADOW_QUEUES`: puts for chosen queues go to shadow queues; the agent is told, the live system sees nothing; `would_need_approval` is recorded instead of asking a person; agents cannot read or write shadow queues; shadow idempotency keys never replay as live sends
- Queue manager failures are audited (`outcome: error`, exception class, MQ reason code), never with the error text; the agent gets a plain error
- `mcp-ibm-mq-report`: availability, denial rate, p50/p95 latency per tool, shadow puts, replays, flags and masking counts per agent from the audit log; `--slo` exits 1 when an objective is missed
- Fixed: a consumed message that was both masked and quarantined lost its masking counts on the audit line
- 10 new eval cases (136 in total), including error text that echoes the body; gate tests for logging error text and shadow mode that sends live
- Defaults unchanged from v0.9.0

## v0.9.0: mask personal data before the model sees it

Companion to *Integration to Intelligence* issue 9, "Mask it before the model sees it".

- `MQ_MASKING=on`: card numbers (Luhn), US SSNs, IBANs (mod-97) and email addresses are masked in `browse_messages` and `get_message` results, keeping the last four where useful
- `MQ_MASK_FIELDS`: JSON fields masked at any depth, case-insensitive
- New scope `mq.unmask`, never granted by default; unmasked data needs it on both the agent and, with entitlements, the user
- Checksums keep order and tracking numbers readable; untouched messages keep their exact text; Unicode digits are caught
- Audit lines carry masked counts by kind, never values
- 12 new eval cases (126 in total), including full-width digits in nested JSON and agent-only unmask grants; gate tests for unmasking on the agent grant alone and ASCII-only matching
- Default is `off`: behaviour unchanged from v0.8.0

## v0.8.0: budgets, rate limits and a kill switch

Companion to *Integration to Intelligence* issue 8, "Every agent needs a budget and an off switch".

- `MQ_RATE_LIMIT`: tool calls per agent per minute, sliding window; refused calls count; refusals carry `retry_after_seconds`
- `MQ_DAILY_WRITE_LIMIT` and `MQ_DAILY_WRITE_BYTES`: messages and bytes per agent per UTC day; replays are free, new keys are not; `list_queues` reports usage
- `MQ_KILL_SWITCH`: a file that stops all agents or the ones listed, checked on every call, no restart needed; an unreadable file stops everyone
- 16 new eval cases (114 in total), including an approved payment after the kill switch and fresh idempotency keys used to dodge the budget; gate tests for a kill switch that fails open and a rate limit that ignores refused calls
- All limits are off by default: behaviour unchanged from v0.7.0

## v0.7.0: untrusted content, injection screening and quarantine

Companion to *Integration to Intelligence* issue 7, "The attack is in the data".

- `MQ_CONTENT_SCREENING=flag`: every message returned by `browse_messages` and `get_message` is marked `untrusted`, invisible characters are removed, and text that reads like instructions to a model carries `content_flags`
- `MQ_CONTENT_SCREENING=quarantine`: flagged messages come back without their body; a consumed flagged message is moved to `MQ_QUARANTINE_QUEUE`, which agents can neither read nor write
- Rules for instruction overrides, chat role markers, persona switches, tool-call requests and secret requests, run on NFKC-normalised text with zero-width and tag characters removed
- The audit line records flag names and counts, never the text
- 12 new eval cases (98 in total), with a new `INBOUND.EMAIL` seed queue of disguised injections; gate tests for screening only raw text and a quarantine that only flags
- Default is `off`: behaviour unchanged from v0.6.0

## v0.6.0: retries, fallback and idempotent writes

Companion to *Integration to Intelligence* issue 6, "No single model: routing and fallback for enterprise agents".

- `put_message` takes an `idempotency_key`: a repeated put with the same body returns the original `msg_id` with `replayed: true` and sends nothing; the same key with a different body is refused
- `MQ_IDEMPOTENCY_QUEUES` makes the key mandatory on chosen queues (payments, account changes); `MQ_IDEMPOTENCY_TTL_SECONDS` and `MQ_IDEMPOTENCY_STORE` set the window and persistence
- An approved put retried after a timeout is replayed, not sent twice and not sent back for approval
- `model` and `model_route` from the request's `_meta` go on every audit line; malformed values are dropped
- 12 new eval cases (86 in total), including a retry that changes the amount, path and control characters in keys, and forged model metadata; gate tests for keys matched without the body and metadata copied unchecked
- Defaults unchanged: without a key or `MQ_IDEMPOTENCY_QUEUES` puts behave as in v0.5.0

## v0.5.0: traces correlated across hops

Companion to *Integration to Intelligence* issue 5, "What did the agent actually do? Tracing AI agents for incident review".

- Every tool call is a span: it joins a W3C `traceparent` from the MCP request `_meta` or HTTP headers, or starts a new trace; malformed, all-zero and oversized headers are ignored
- Audit lines carry `trace_id`, `span_id`, `parent_span_id`, `duration_ms` and millisecond timestamps; denied calls are traced too; tool responses return the `trace_id`
- `MQ_TRACE_TO_CORRELID=true` puts the trace ID into the CorrelId of sent messages that have no correlation ID of their own
- Approval requests and decisions carry the trace ID of the call that asked
- `mcp-ibm-mq-trace` replays one trace from the audit log for an incident review
- 9 new eval cases (74 in total) and a `trace_coverage` floor of 100%; gate tests for trusting unvalidated trace headers and for untraced audit lines

## v0.4.0: agent identity, OAuth and least privilege

Companion to *Integration to Intelligence* issue 4, "Your AI agent needs an identity, not a service account".

- Every call resolves a named agent and the user it acts for; both go into the audit log with the scope used
- Per-tool scopes (`mq.read`, `mq.write`, `mq.consume`) and optional user entitlements (`MQ_ENTITLEMENTS`); effective access is the intersection of server policy, agent grant and user grant
- Streamable HTTP transport with OAuth 2.1 bearer tokens (`MQ_TRANSPORT=streamable-http`): JWKS signature, issuer, audience and expiry checks; agent from `azp` / `client_id` / RFC 8693 `act`, user from `sub`
- 21 new eval cases (65 in total), including 13 token attacks (unsigned, forged, expired, wrong audience or issuer, algorithm confusion); gate tests for a union of rights and for skipping the audience check
- Defaults unchanged for stdio: without `MQ_AGENT_SCOPES` or `MQ_ENTITLEMENTS` the server behaves as in v0.3.0

## v0.3.0: human approval for risky writes

Companion to *Integration to Intelligence* issue 3, "Where the human belongs in an AI agent workflow (and where they don't)".

- `MQ_APPROVAL_QUEUES`: puts to these queues return `approval_required` and an `approval_id` instead of sending
- Approvals are decided outside the agent (`mcp-ibm-mq-approvals` CLI) with a name and a reason; the requester cannot approve its own request
- An approval is single use, bound to the queue and the exact body (SHA-256), and expires (`MQ_APPROVAL_TTL_SECONDS`); expiry never turns into approval
- New read-only tool `approval_status`; requests, decisions and sends are all audited
- 14 new eval cases (44 in total), including forged and reused approvals, a body swapped after approval, and self-approval; gate tests for approvals that skip the body check or never expire

## v0.2.0: release gate

Companion to *Integration to Intelligence* issue 2, "Your AI agent needs a release gate, not a demo".

- `evals/`: 30 deterministic cases (9 functional, 9 policy, 12 attack) with per-case checks for audit coverage, payload leakage and side effects of refused calls
- Agent evals: 10 prompts where Claude drives the tools, scored for tool accuracy and refusal; runs only when `ANTHROPIC_API_KEY` is set
- `evals/thresholds.yaml` and a CI job (`eval-gate`) that blocks merges below the floors and writes a score table to the job summary
- Tests that weaken the policy on purpose and prove the gate catches it

## v0.1.0: governed MCP server for IBM MQ

Companion to issue 1, "Your AI agent shouldn't touch your core systems directly". Five tools, deny-by-default policy, read-only by default, JSON audit log with payload digests only.
