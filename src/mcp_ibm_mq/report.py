"""SLO report from the audit log: how the agents behaved, and whether it is good enough.

The audit log already has one line per call with the agent, the tool, the
outcome and the duration. This turns it into the numbers an operations review
or a go-live decision needs:

* availability: calls that did not fail at the queue manager (denials are the
  controls working, not failures);
* denial rate: how often agents ask for things they may not do, a sign of a
  bad prompt or a probing agent;
* latency: p50 and p95 per tool;
* what shadow mode would have done: puts sent to shadow queues, and how many
  of them would have needed a person's approval;
* retries replayed, content flagged, values masked, approvals requested.

    mcp-ibm-mq-report --log audit.jsonl
    mcp-ibm-mq-report --log audit.jsonl --since 2026-12-01 --slo availability=99.9 --slo p95_ms=250

With ``--slo`` the exit code is 1 when any objective is missed, so a pipeline
can hold a rollout (for example: stay in shadow mode) until the numbers are right.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Iterable

SLO_KEYS = {"availability", "p95_ms", "denial_rate"}


def _pct(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))
    return round(ordered[index], 3)


def load(lines: Iterable[str], since: str | None = None) -> list[dict[str, Any]]:
    events = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict) or "tool" not in event:
            continue
        if since and str(event.get("ts", "")) < since:
            continue
        events.append(event)
    return events


def summarise(events: list[dict[str, Any]]) -> dict[str, Any]:
    calls = [e for e in events if e.get("tool") != "approval_decision"]
    total = len(calls)
    errors = sum(1 for e in calls if e.get("outcome") == "error")
    denied = sum(1 for e in calls if e.get("outcome") == "denied")
    durations = [float(e["duration_ms"]) for e in calls if isinstance(e.get("duration_ms"), (int, float))]
    tools: dict[str, dict[str, Any]] = {}
    for e in calls:
        t = tools.setdefault(e["tool"], {"calls": 0, "outcomes": {}, "_d": []})
        t["calls"] += 1
        t["outcomes"][e.get("outcome")] = t["outcomes"].get(e.get("outcome"), 0) + 1
        if isinstance(e.get("duration_ms"), (int, float)):
            t["_d"].append(float(e["duration_ms"]))
    for t in tools.values():
        d = t.pop("_d")
        t["p50_ms"], t["p95_ms"] = _pct(d, 0.5), _pct(d, 0.95)
    agents: dict[str, dict[str, int]] = {}
    for e in calls:
        a = agents.setdefault(str(e.get("actor")), {"calls": 0, "denied": 0, "errors": 0})
        a["calls"] += 1
        a["denied"] += e.get("outcome") == "denied"
        a["errors"] += e.get("outcome") == "error"
    masked: dict[str, int] = {}
    for e in calls:
        for kind, n in (e.get("masked") or {}).items():
            masked[kind] = masked.get(kind, 0) + int(n)
    shadowed = [e for e in calls if e.get("outcome") == "shadowed"]
    return {
        "calls": total,
        "availability": round(100 * (1 - errors / total), 3) if total else None,
        "denial_rate": round(100 * denied / total, 3) if total else None,
        "p50_ms": _pct(durations, 0.5),
        "p95_ms": _pct(durations, 0.95),
        "errors": errors,
        "denied": denied,
        "replayed": sum(1 for e in calls if e.get("outcome") == "replayed"),
        "approvals_requested": sum(1 for e in calls if e.get("outcome") == "approval_required"),
        "shadowed": len(shadowed),
        "shadow_would_need_approval": sum(1 for e in shadowed if e.get("would_need_approval")),
        "content_flagged": sum(int(e.get("flagged") or 0) for e in calls)
        + sum(1 for e in calls if e.get("tool") == "get_message" and e.get("content_flags")),
        "masked": masked,
        "tools": tools,
        "agents": agents,
    }


def parse_slo(items: list[str]) -> dict[str, float]:
    out = {}
    for item in items:
        key, _, value = item.partition("=")
        if key not in SLO_KEYS or not value:
            raise SystemExit(f"--slo takes {', '.join(sorted(SLO_KEYS))} as name=number, got {item!r}")
        out[key] = float(value)
    return out


def check(summary: dict[str, Any], slo: dict[str, float]) -> list[str]:
    missed = []
    if "availability" in slo and (summary["availability"] or 0) < slo["availability"]:
        missed.append(f"availability {summary['availability']}% < {slo['availability']}%")
    if "p95_ms" in slo and summary["p95_ms"] is not None and summary["p95_ms"] > slo["p95_ms"]:
        missed.append(f"p95 {summary['p95_ms']} ms > {slo['p95_ms']} ms")
    if "denial_rate" in slo and (summary["denial_rate"] or 0) > slo["denial_rate"]:
        missed.append(f"denial rate {summary['denial_rate']}% > {slo['denial_rate']}%")
    return missed


def render(summary: dict[str, Any], missed: list[str] | None = None) -> str:
    s = summary
    lines = [
        f"Calls: {s['calls']}  availability: {s['availability']}%  denial rate: {s['denial_rate']}%  "
        f"p50: {s['p50_ms']} ms  p95: {s['p95_ms']} ms",
        f"Errors: {s['errors']}  denied: {s['denied']}  replayed: {s['replayed']}  "
        f"approvals requested: {s['approvals_requested']}  content flagged: {s['content_flagged']}",
        f"Shadow puts: {s['shadowed']} (would have needed approval: {s['shadow_would_need_approval']})",
        f"Masked: {', '.join(f'{k} {v}' for k, v in sorted(s['masked'].items())) or 'none'}",
        "",
        "| Tool | Calls | Outcomes | p50 ms | p95 ms |",
        "| --- | --- | --- | --- | --- |",
    ]
    for name, t in sorted(s["tools"].items()):
        outcomes = ", ".join(f"{k} {v}" for k, v in sorted(t["outcomes"].items(), key=lambda kv: str(kv[0])))
        lines.append(f"| {name} | {t['calls']} | {outcomes} | {t['p50_ms']} | {t['p95_ms']} |")
    lines += ["", "| Agent | Calls | Denied | Errors |", "| --- | --- | --- | --- |"]
    for name, a in sorted(s["agents"].items()):
        lines.append(f"| {name} | {a['calls']} | {a['denied']} | {a['errors']} |")
    if missed is not None:
        lines += ["", "SLO: " + ("**missed**: " + "; ".join(missed) if missed else "**met**")]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SLO report from the MCP IBM MQ audit log.")
    parser.add_argument("--log", required=True, help="audit log (JSON lines)")
    parser.add_argument("--since", help="only events at or after this ISO timestamp, e.g. 2026-12-01")
    parser.add_argument("--slo", action="append", default=[], help="objective, e.g. availability=99.9")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    opts = parser.parse_args(argv)
    with Path(opts.log).open(encoding="utf-8") as fh:
        summary = summarise(load(fh, opts.since))
    slo = parse_slo(opts.slo)
    missed = check(summary, slo) if slo else None
    if opts.json:
        print(json.dumps({**summary, "slo_missed": missed}, indent=2, sort_keys=True))
    else:
        print(render(summary, missed))
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
