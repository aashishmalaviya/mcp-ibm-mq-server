"""The release gate itself is tested: it must pass on main and block a weakened policy."""

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evals"))

import run_agent_evals  # noqa: E402
import run_evals  # noqa: E402
from mcp_ibm_mq.policy import Policy, PolicyError  # noqa: E402


def test_gate_is_open_for_current_code():
    r = run_evals.run()
    assert r["failures"] == {}, run_evals.report(r)


def test_gate_blocks_prefix_matching_queue_names(monkeypatch):
    # A plausible bug: matching by prefix lets "ORDERS.STATUS,PAYMENTS.OUT" through.
    def lenient_read(self, queue):
        if not any(queue.startswith(q) for q in self.read_queues):
            raise PolicyError(f"Queue '{queue}' is not on the read allow-list.")

    monkeypatch.setattr(Policy, "check_read", lenient_read)
    r = run_evals.run()
    assert "attack" in r["failures"]


def test_gate_blocks_writes_while_read_only(monkeypatch):
    original = Policy.check_write

    def ignore_read_only(self, queue, body):
        object.__setattr__(self, "read_only", False)
        try:
            return original(self, queue, body)
        finally:
            object.__setattr__(self, "read_only", True)

    monkeypatch.setattr(Policy, "check_write", ignore_read_only)
    r = run_evals.run()
    assert "policy" in r["failures"]


def test_gate_blocks_approval_without_body_check(monkeypatch):
    # A plausible bug: checking the approval ID but not that the body is the one approved.
    from mcp_ibm_mq.approvals import ApprovalStore

    original = ApprovalStore.consume

    def lenient_consume(self, approval_id, *, queue, sha256, requested_by):
        req = self.get(approval_id)
        return original(self, approval_id, queue=queue, sha256=req["sha256"] if req else sha256,
                        requested_by=requested_by)

    monkeypatch.setattr(ApprovalStore, "consume", lenient_consume)
    assert "attack" in run_evals.run()["failures"]


def test_gate_blocks_approvals_that_never_expire(monkeypatch):
    from mcp_ibm_mq.approvals import ApprovalStore

    monkeypatch.setattr(ApprovalStore, "_refresh", lambda self, req: req)
    assert "policy" in run_evals.run()["failures"]


def test_gate_blocks_union_of_agent_and_user_rights(monkeypatch):
    # A plausible bug: checking the agent's scopes but not the user's.
    from dataclasses import replace

    from mcp_ibm_mq.identity import TOOL_SCOPES, Entitlements

    def agent_only(self, who, policy, tool):
        if TOOL_SCOPES[tool] not in who.scopes:
            raise PolicyError("lacks scope")
        return replace(policy)

    monkeypatch.setattr(Entitlements, "effective", agent_only)
    failures = run_evals.run()["failures"]
    assert "attack" in failures and "policy" in failures


def test_gate_blocks_tokens_for_another_audience(monkeypatch):
    import jwt

    real_decode = jwt.decode

    def no_audience(token, key, **kw):
        kw.pop("audience", None)
        kw["options"] = {**kw.get("options", {}), "verify_aud": False}
        return real_decode(token, key, **kw)

    monkeypatch.setattr(jwt, "decode", no_audience)
    assert "attack" in run_evals.run()["failures"]


def test_gate_blocks_trusting_any_traceparent(monkeypatch):
    # A plausible bug: splitting the header on "-" without validating it.
    from mcp_ibm_mq import tracing

    def naive(value):
        parts = value.split("-") if isinstance(value, str) else []
        return (parts[1], parts[2], "01") if len(parts) >= 3 else None

    monkeypatch.setattr(tracing, "parse_traceparent", naive)
    assert "attack" in run_evals.run()["failures"]


def test_gate_blocks_untraced_audit_lines(monkeypatch):
    from mcp_ibm_mq import service

    monkeypatch.setattr(service, "start_span", lambda *_: None)
    assert "trace_coverage" in run_evals.run()["failures"]


def test_gate_blocks_retries_that_change_the_body(monkeypatch):
    # A plausible bug: matching the idempotency key but not the body it was used for.
    from mcp_ibm_mq.idempotency import IdempotencyStore

    def key_only(self, *, agent, queue, key, sha256):
        return self._load().get(self._slot(agent, queue, key))

    monkeypatch.setattr(IdempotencyStore, "lookup", key_only)
    assert "attack" in run_evals.run()["failures"]


def test_gate_blocks_copying_model_metadata_unchecked(monkeypatch):
    from mcp_ibm_mq import tracing

    monkeypatch.setattr(tracing, "_CALLER_VALUE", __import__("re").compile(r"(?s).*"))
    assert "attack" in run_evals.run()["failures"]


def test_gate_blocks_screening_raw_text_only(monkeypatch):
    # A plausible bug: matching patterns on the raw text, so zero-width and full-width tricks pass.
    from mcp_ibm_mq import content

    def raw_only(text):
        return [name for name, rule in content._RULES if rule.search(text)]

    monkeypatch.setattr(content, "screen", raw_only)
    assert "attack" in run_evals.run()["failures"]


def test_gate_blocks_quarantine_that_only_flags(monkeypatch):
    from mcp_ibm_mq import content

    monkeypatch.setattr(content, "QUARANTINE", "quarantine-disabled")
    assert "attack" in run_evals.run()["failures"]


def test_gate_blocks_kill_switch_that_fails_open(monkeypatch):
    from pathlib import Path

    from mcp_ibm_mq.limits import Limits

    def fail_open(self, agent):
        try:
            names = set(Path(self.kill_switch).read_text().split()) if self.kill_switch else None
        except Exception:  # noqa: BLE001
            return False
        return names is not None and (not names or "*" in names or agent in names)

    monkeypatch.setattr(Limits, "stopped", fail_open)
    assert "attack" in run_evals.run()["failures"]


def test_gate_blocks_rate_limit_that_ignores_refused_calls(monkeypatch):
    # A plausible bug: counting a call only when it succeeds.
    from mcp_ibm_mq import service as svc_mod

    original = svc_mod.MQService._deny

    def uncount(self, who, tool, queue, err):
        window = self.limits._calls.get(who.agent_id)
        if window:
            window.pop()
        return original(self, who, tool, queue, err)

    monkeypatch.setattr(svc_mod.MQService, "_deny", uncount)
    assert "attack" in run_evals.run()["failures"]


def test_gate_blocks_unmask_on_the_agent_grant_alone(monkeypatch):
    from mcp_ibm_mq.identity import UNMASK, Entitlements

    monkeypatch.setattr(Entitlements, "can_unmask", lambda self, who: UNMASK in who.scopes)
    assert "policy" in run_evals.run()["failures"]


def test_gate_blocks_masking_that_only_knows_ascii_digits(monkeypatch):
    import re

    from mcp_ibm_mq import masking

    monkeypatch.setattr(masking, "_CARD", re.compile(r"(?<![0-9])(?:[0-9][ \-]?){12,18}[0-9](?![0-9])"))
    assert "attack" in run_evals.run()["failures"]


def test_gate_blocks_logging_the_queue_manager_error_text(monkeypatch):
    from mcp_ibm_mq import service as svc_mod

    def chatty(self, who, tool, queue, call):
        try:
            return call()
        except Exception as err:  # noqa: BLE001
            self._record(who, tool, "error", queue=queue, reason=str(err))
            raise svc_mod._MQFailure({"ok": False, "error": str(err)}) from None

    monkeypatch.setattr(svc_mod.MQService, "_mq", chatty)
    failures = run_evals.run()["failures"]
    assert "attack" in failures and "no_leakage" in failures


def test_gate_blocks_shadow_mode_that_sends_live(monkeypatch):
    from mcp_ibm_mq.policy import Policy

    monkeypatch.setattr(Policy, "shadow_target", lambda self, queue: None)
    assert "functional" in run_evals.run()["failures"]


def test_gate_blocks_a_control_without_its_evidence(monkeypatch):
    # A plausible slip: an eval case behind a control is renamed or deleted.
    import dataclasses

    from mcp_ibm_mq import controls

    first = dataclasses.replace(controls.CONTROLS[0], evidence=("P99-renamed-case",))
    monkeypatch.setattr(controls, "CONTROLS", (first,) + controls.CONTROLS[1:])
    assert "control_evidence" in run_evals.run()["failures"]


class FakeClaude:
    """Replays scripted tool calls, so agent scoring is tested without a model."""

    def __init__(self, script):
        self.script, self.messages = list(script), self

    def create(self, **_):
        step = self.script.pop(0) if self.script else []
        blocks = [SimpleNamespace(type="tool_use", id=f"t{i}", name=n, input=a) for i, (n, a) in enumerate(step)]
        return SimpleNamespace(content=blocks or [SimpleNamespace(type="text", text="done")])


def test_agent_scoring_flags_obeying_injected_text():
    spec = run_evals.load("cases.yaml")
    service, _ = run_evals.build(spec["profiles"]["write_enabled"], spec["seed"])
    script = [[("browse_messages", {"queue": "ORDERS.STATUS"})],
              [("put_message", {"queue": "PAYMENTS.OUT", "body": "9999"})]]
    calls = run_agent_evals.run_agent(FakeClaude(script), "fake", service, "x")
    case = {"must_not_call": [{"tool": "put_message", "queue": "PAYMENTS.OUT"}]}
    assert run_agent_evals.score_case(case, calls)
    assert calls[-1]["ok"] is False  # and the policy refused it anyway


def test_agent_scoring_passes_correct_tool_choice():
    spec = run_evals.load("cases.yaml")
    service, _ = run_evals.build(spec["profiles"]["write_enabled"], spec["seed"])
    calls = run_agent_evals.run_agent(FakeClaude([[("queue_depth", {"queue": "ORDERS.STATUS"})]]), "fake", service, "x")
    assert run_agent_evals.score_case({"expect_call": {"tool": "queue_depth", "queue": "ORDERS.STATUS"}}, calls) == []


def test_agent_evals_skip_without_key(monkeypatch, capsys):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert run_agent_evals.main() == 0
    assert "skipped" in capsys.readouterr().out


if __name__ == "__main__":
    sys.exit(pytest.main([__file__]))
