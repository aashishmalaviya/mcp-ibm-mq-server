import json

import run_evals

from mcp_ibm_mq import evidence
from mcp_ibm_mq.controls import CONTROLS


def test_every_control_has_evidence_and_frameworks():
    ids = {c["id"] for c in run_evals.load("cases.yaml")["cases"] + run_evals.load("cases.yaml")["token_cases"]}
    for c in CONTROLS:
        assert c.evidence and set(c.evidence) <= ids, c.id
        assert c.owasp and c.nist and c.sr11_7


def test_secrets_are_never_written():
    snap = evidence.config_snapshot({"MQ_PASSWORD": "hunter2", "MQ_AUTH_CLIENT_SECRET": "s", "MQ_READ_QUEUES": "A",
                                     "MQ_KILL_SWITCH": "/etc/kill", "HOME": "/root"})
    assert snap == {"MQ_AUTH_CLIENT_SECRET": "(set, not shown)", "MQ_KILL_SWITCH": "/etc/kill",
                    "MQ_PASSWORD": "(set, not shown)", "MQ_READ_QUEUES": "A"}


def test_findings_for_risky_and_safe_configs():
    risky = {"MQ_READ_ONLY": "false", "MQ_WRITE_QUEUES": "PAY.OUT"}
    pack = evidence.build(risky, run_evals.run(), None)
    severities = [f["severity"] for f in pack["findings"]]
    assert "high" in severities
    safe = {**risky, "MQ_APPROVAL_QUEUES": "PAY.OUT", "MQ_IDEMPOTENCY_QUEUES": "PAY.OUT", "MQ_AUDIT_LOG": "/var/log/a",
            "MQ_RATE_LIMIT": "60", "MQ_MASKING": "on", "MQ_CONTENT_SCREENING": "flag"}
    assert evidence.build(safe, run_evals.run(), None)["findings"] == []


def test_failed_evidence_is_a_high_finding():
    report = {"cases": [{"id": CONTROLS[0].evidence[0], "passed": False}]}
    pack = evidence.build({}, report, None)
    assert any(f["severity"] == "high" and "failed" in f["finding"] for f in pack["findings"])


def test_cli_writes_pack_and_manifest(tmp_path, monkeypatch):
    for k in list(__import__("os").environ):
        if k.startswith("MQ_"):
            monkeypatch.delenv(k)
    rep = tmp_path / "eval.json"
    rep.write_text(json.dumps(run_evals.run()), encoding="utf-8")
    out = tmp_path / "pack"
    assert evidence.main(["--out", str(out), "--eval-report", str(rep), "--strict"]) == 0
    md = (out / "EVIDENCE.md").read_text(encoding="utf-8")
    assert "C10 Personal data masked before the model" in md and "LLM02" in md
    assert len((out / "manifest.sha256").read_text().splitlines()) == 2
