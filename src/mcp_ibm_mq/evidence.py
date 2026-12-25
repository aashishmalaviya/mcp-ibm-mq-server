"""Evidence pack for a model risk, security or audit review.

    mcp-ibm-mq-evidence --out evidence/ --eval-report eval-report.json --log audit.jsonl

Writes, for the configuration in the current environment:

* ``EVIDENCE.md``: a readable pack: version, configuration, each control with
  whether it is on and the result of its eval cases, an SLO summary from the
  audit log, and findings;
* ``evidence.json``: the same, machine-readable;
* ``manifest.sha256``: SHA-256 of both, so the pack can be filed and checked.

Secrets in the environment (passwords, tokens, keys) are never written: only
whether they are set. With ``--strict`` the exit code is 1 when there is a
high finding (for example writes without approvals, or a failed eval case
behind a control), so a deployment pipeline can stop on it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from importlib import metadata
from pathlib import Path
from typing import Any

from . import report
from .controls import CONTROLS, as_dicts
from .policy import Policy

_SECRET_WORDS = ("PASSWORD", "SECRET", "TOKEN", "KEY")


def version() -> str:
    try:
        return metadata.version("mcp-ibm-mq-server")
    except metadata.PackageNotFoundError:
        return "unknown"


def config_snapshot(env: dict[str, str]) -> dict[str, str]:
    out = {}
    for name in sorted(env):
        if not name.startswith("MQ_"):
            continue
        secret = any(word in name for word in _SECRET_WORDS) and name != "MQ_KILL_SWITCH"
        out[name] = "(set, not shown)" if secret and env[name] else env[name]
    return out


def findings(policy: Policy, env: dict[str, str], eval_report: dict[str, Any] | None) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []

    def add(severity: str, text: str) -> None:
        out.append({"severity": severity, "finding": text})

    writes = not policy.read_only and bool(policy.write_queues)
    if writes and not policy.approval_queues:
        add("high", "Writes are enabled and no queue needs a person's approval (MQ_APPROVAL_QUEUES).")
    if writes and not (env.get("MQ_AUDIT_LOG") or "").strip():
        add("medium", "The audit log goes to stderr only; set MQ_AUDIT_LOG and ship it to the SIEM.")
    if writes and not policy.idempotency_queues:
        add("medium", "No queue requires an idempotency key; a retried put can be sent twice.")
    if policy.allow_destructive_get and not policy.read_only and policy.content_screening == "off":
        add("medium", "Agents can consume messages and content screening is off.")
    if not any((env.get(n) or "").strip() for n in ("MQ_RATE_LIMIT", "MQ_KILL_SWITCH")):
        add("medium", "No rate limit and no kill switch: an agent in a loop cannot be bounded or stopped quickly.")
    if policy.masking != "on":
        add("low", "Masking is off: personal data in messages reaches the model as is.")
    if policy.content_screening == "off":
        add("low", "Content screening is off: message text reaches the model unmarked.")
    if eval_report is None:
        add("medium", "No eval report given (--eval-report): control evidence is not attached.")
    else:
        results = {c["id"]: c["passed"] for c in eval_report.get("cases", [])}
        for control in CONTROLS:
            for case in control.evidence:
                if case not in results:
                    add("high", f"{control.id} {control.name}: eval case {case} is missing from the report.")
                elif not results[case]:
                    add("high", f"{control.id} {control.name}: eval case {case} failed.")
    return out


def build(env: dict[str, str], eval_report: dict[str, Any] | None, log: str | None) -> dict[str, Any]:
    policy = Policy.from_env(env)
    results = {c["id"]: c["passed"] for c in (eval_report or {}).get("cases", [])}
    controls = as_dicts(policy, env)
    for row in controls:
        row["evidence_results"] = {case: results.get(case) for case in row["evidence"]}
    summary = None
    if log:
        with open(log, encoding="utf-8") as fh:
            summary = report.summarise(report.load(fh))
    return {
        "server": "mcp-ibm-mq-server",
        "version": version(),
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "configuration": config_snapshot(env),
        "controls": controls,
        "eval_scores": (eval_report or {}).get("scores"),
        "audit_summary": summary,
        "findings": findings(policy, env, eval_report),
    }


def render(pack: dict[str, Any]) -> str:
    lines = [
        f"# Evidence pack: {pack['server']} {pack['version']}",
        "",
        f"Generated {pack['generated_at']}. Framework references support a review; they are not a certification.",
        "",
        "## Findings",
        "",
    ]
    if pack["findings"]:
        lines += [f"- **{f['severity']}**: {f['finding']}" for f in pack["findings"]]
    else:
        lines.append("None.")
    lines += ["", "## Controls", "", "| Control | On | OWASP LLM | NIST AI RMF | SR 11-7 | Evidence |",
              "| --- | --- | --- | --- | --- | --- |"]
    for c in pack["controls"]:
        ev = c["evidence_results"]
        passed = sum(1 for v in ev.values() if v)
        shown = f"{passed}/{len(ev)} passed" if any(v is not None for v in ev.values()) else f"{len(ev)} cases (no report)"
        lines.append(f"| {c['id']} {c['name']} | {'yes' if c['enabled'] else 'no'} | {'; '.join(c['owasp'])} | "
                     f"{', '.join(c['nist'])} | {c['sr11_7']} | {shown} |")
    lines += ["", "## Configuration", "", "| Variable | Value |", "| --- | --- |"]
    lines += [f"| `{k}` | `{v}` |" for k, v in pack["configuration"].items()] or ["| *(none set)* | |"]
    if pack["eval_scores"]:
        lines += ["", "## Eval scores", "", "| Score | Result |", "| --- | --- |"]
        lines += [f"| {k} | {v:.0%} |" for k, v in sorted(pack["eval_scores"].items())]
    if pack["audit_summary"]:
        lines += ["", "## Operations (from the audit log)", "", report.render(pack["audit_summary"])]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write an evidence pack for a model risk review.")
    parser.add_argument("--out", required=True, help="directory to write the pack to")
    parser.add_argument("--eval-report", help="JSON from evals/run_evals.py --json")
    parser.add_argument("--log", help="audit log (JSON lines) for the operations summary")
    parser.add_argument("--strict", action="store_true", help="exit 1 when there is a high finding")
    opts = parser.parse_args(argv)
    eval_report = json.loads(Path(opts.eval_report).read_text(encoding="utf-8")) if opts.eval_report else None
    pack = build(dict(os.environ), eval_report, opts.log)
    out = Path(opts.out)
    out.mkdir(parents=True, exist_ok=True)
    files = {"evidence.json": json.dumps(pack, indent=2, sort_keys=True) + "\n", "EVIDENCE.md": render(pack)}
    manifest = []
    for name, text in files.items():
        (out / name).write_text(text, encoding="utf-8")
        manifest.append(f"{hashlib.sha256(text.encode('utf-8')).hexdigest()}  {name}")
    (out / "manifest.sha256").write_text("\n".join(manifest) + "\n", encoding="utf-8")
    high = [f for f in pack["findings"] if f["severity"] == "high"]
    print(f"Wrote {out}/EVIDENCE.md, evidence.json, manifest.sha256: "
          f"{len(pack['controls'])} controls, {len(pack['findings'])} findings ({len(high)} high).")
    return 1 if opts.strict and high else 0


if __name__ == "__main__":
    sys.exit(main())
