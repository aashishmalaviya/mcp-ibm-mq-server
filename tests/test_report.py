import json

from mcp_ibm_mq import report
from mcp_ibm_mq.audit import AuditLog
from mcp_ibm_mq.mq_client import InMemoryClient
from mcp_ibm_mq.policy import Policy
from mcp_ibm_mq.service import MQService


def _lines():
    rows = [
        {"ts": "2026-12-01T10:00:00Z", "tool": "browse_messages", "outcome": "ok", "actor": "a", "duration_ms": 2.0,
         "masked": {"card": 2}, "flagged": 1},
        {"ts": "2026-12-01T10:00:01Z", "tool": "put_message", "outcome": "denied", "actor": "a", "duration_ms": 1.0},
        {"ts": "2026-12-01T10:00:02Z", "tool": "put_message", "outcome": "shadowed", "actor": "b", "duration_ms": 4.0,
         "would_need_approval": True},
        {"ts": "2026-12-02T10:00:00Z", "tool": "queue_depth", "outcome": "error", "actor": "b", "duration_ms": 40.0},
        {"ts": "2026-12-02T10:00:01Z", "tool": "approval_decision", "outcome": "approved", "actor": "human:jane"},
    ]
    return [json.dumps(r) for r in rows] + ["not json", ""]


def test_summary_numbers():
    s = report.summarise(report.load(_lines()))
    assert s["calls"] == 4 and s["errors"] == 1 and s["denied"] == 1
    assert s["availability"] == 75.0 and s["denial_rate"] == 25.0
    assert s["shadowed"] == 1 and s["shadow_would_need_approval"] == 1
    assert s["masked"] == {"card": 2} and s["content_flagged"] == 1
    assert s["agents"]["b"] == {"calls": 2, "denied": 0, "errors": 1}


def test_since_and_slo(tmp_path, capsys):
    log = tmp_path / "audit.jsonl"
    log.write_text("\n".join(_lines()), encoding="utf-8")
    assert report.main(["--log", str(log), "--since", "2026-12-02"]) == 0
    assert "Calls: 1" in capsys.readouterr().out
    assert report.main(["--log", str(log), "--slo", "availability=99.9"]) == 1
    assert "missed" in capsys.readouterr().out
    assert report.main(["--log", str(log), "--slo", "denial_rate=50", "--json"]) == 0


def test_shadow_key_never_replays_as_a_live_send():
    client = InMemoryClient({"Q": [], "Q.SHADOW": []})
    shadow = MQService(client, Policy(write_queues=frozenset({"Q"}), read_only=False,
                                      shadow_queues={"Q": "Q.SHADOW"}), AuditLog(path="", stream=open("/dev/null", "w")))
    first = shadow.put_message("Q", "{}", idempotency_key="K-1")
    live = MQService(client, Policy(write_queues=frozenset({"Q"}), read_only=False),
                     AuditLog(path="", stream=open("/dev/null", "w")), idempotency=shadow.idempotency)
    second = live.put_message("Q", "{}", idempotency_key="K-1")
    assert first["shadow"] and not second.get("replayed") and client.depth("Q") == 1
