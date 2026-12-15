import io
import json

import pytest

from mcp_ibm_mq.audit import AuditLog
from mcp_ibm_mq.idempotency import IdempotencyError, IdempotencyStore
from mcp_ibm_mq.mq_client import InMemoryClient
from mcp_ibm_mq.policy import Policy
from mcp_ibm_mq.service import MQService
from mcp_ibm_mq.tracing import caller_from_meta, incoming_caller


class Clock:
    now = 1_800_000_000.0

    def __call__(self):
        return self.now


def test_file_store_survives_a_restart(tmp_path):
    path = tmp_path / "keys.json"
    first = IdempotencyStore(str(path))
    first.remember(agent="a", queue="Q", key="k-1", sha256="abc", msg_id="m1", trace_id=None)
    again = IdempotencyStore(str(path))
    assert again.lookup(agent="a", queue="Q", key="k-1", sha256="abc")["msg_id"] == "m1"
    with pytest.raises(IdempotencyError):
        again.lookup(agent="a", queue="Q", key="k-1", sha256="other")


def test_keys_are_per_agent_and_queue():
    store = IdempotencyStore()
    store.remember(agent="a", queue="Q", key="k", sha256="x", msg_id="m1", trace_id=None)
    assert store.lookup(agent="b", queue="Q", key="k", sha256="y") is None
    assert store.lookup(agent="a", queue="R", key="k", sha256="y") is None


def test_expired_keys_are_dropped():
    clock = Clock()
    store = IdempotencyStore(ttl_seconds=10, clock=clock)
    store.remember(agent="a", queue="Q", key="k", sha256="x", msg_id="m1", trace_id=None)
    clock.now += 11
    assert store.lookup(agent="a", queue="Q", key="k", sha256="y") is None


def test_caller_metadata_is_whitelisted():
    assert caller_from_meta({"model": "claude-sonnet-5-5", "model_route": "fallback", "x": "y"}) == {
        "model": "claude-sonnet-5-5", "model_route": "fallback"}
    assert caller_from_meta({"model": "a b", "model_route": "x" * 101}) == {}
    assert caller_from_meta(None) == {}


def test_replay_is_audited_with_the_original_trace():
    stream = io.StringIO()
    svc = MQService(InMemoryClient({"PAY.OUT": []}), Policy(write_queues=frozenset({"PAY.OUT"}), read_only=False),
                    AuditLog(path="", stream=stream))
    token = incoming_caller.set({"model": "claude-opus-5-5", "model_route": "primary"})
    try:
        first = svc.put_message("PAY.OUT", "{}", idempotency_key="P-1")
        second = svc.put_message("PAY.OUT", "{}", idempotency_key="P-1")
    finally:
        incoming_caller.reset(token)
    lines = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert second["replayed"] and second["msg_id"] == first["msg_id"]
    assert svc.client.depth("PAY.OUT") == 1
    assert lines[-1]["outcome"] == "replayed" and lines[-1]["original_trace_id"] == first["trace_id"]
    assert lines[-1]["model"] == "claude-opus-5-5"
