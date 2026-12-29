import pytest

from mcp_ibm_mq.limits import LimitError, Limits


class Clock:
    now = 1_800_000_000.0

    def __call__(self):
        return self.now


def test_rate_limit_and_retry_after():
    clock = Clock()
    lim = Limits(rate_per_minute=2, clock=clock)
    lim.admit("a")
    clock.now += 10
    lim.admit("a")
    with pytest.raises(LimitError) as err:
        lim.admit("a")
    assert err.value.retry_after_seconds == 50.0
    lim.admit("b")  # per agent


def test_kill_switch_file(tmp_path):
    path = tmp_path / "kill"
    lim = Limits(kill_switch=str(path))
    assert not lim.stopped("a")
    path.write_text("b\n")
    assert lim.stopped("b") and not lim.stopped("a")
    path.write_text("*\n")
    assert lim.stopped("a")
    path.write_text("")
    assert lim.stopped("a")


def test_kill_switch_fails_closed(tmp_path):
    path = tmp_path / "kill"
    path.write_bytes(b"\xff\xfe\x00")
    assert Limits(kill_switch=str(path)).stopped("a")
    path.unlink()
    path.mkdir()
    assert Limits(kill_switch=str(path)).stopped("a")


def test_daily_budget_and_usage():
    clock = Clock()
    lim = Limits(daily_writes=1, daily_write_bytes=10, clock=clock)
    lim.check_write("a", 5)
    lim.count_write("a", 5)
    assert lim.usage("a") == {"writes_today": 1, "writes_left": 0, "bytes_left": 5, "rate_per_minute": None}
    with pytest.raises(LimitError):
        lim.check_write("a", 1)
    clock.now += 86400
    lim.check_write("a", 5)


def test_from_env_defaults_are_off():
    lim = Limits.from_env({})
    assert (lim.rate_per_minute, lim.daily_writes, lim.daily_write_bytes, lim.kill_switch) == (0, 0, 0, None)
