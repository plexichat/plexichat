"""Lua INCR counters: an unreadable script result is a backend fault.

After the antispam fail-closed fix, ``AtomicWindowCounter`` treats a failed
or unreadable-result (``TypeError``/``ValueError`` from ``int()``) atomic
script as fail-closed denial with no fallback-tier recording. Two sibling
Lua INCR counters still let that unreadable result escape as a bare
``TypeError``/``ValueError`` :

* ``check_rate_limit`` (shared cache helper) documents that a Valkey fault
  does not raise through it -- faults deny (or honour the legacy fail-open
  override for non-critical keys). An unreadable result raised instead.
* ``TwoFactorMixin._check_and_record_2fa_attempt`` documents fail-closed
  denial via ``TwoFactorInvalidError`` on a backend error. An unreadable
  result escaped as ``TypeError``, bypassing the documented denial type
  (and the audit paths keyed on it).

Neither path may record the occurrence in the process-local fallback tier:
the script surface existed, so the local dict serves only the
no-shared-store path. Both counters must deny without touching it.
"""

from __future__ import annotations

import pytest

import src.core.antispam.detector as detector_mod
from src.core.auth.exceptions import TwoFactorInvalidError
from src.core.auth.managers import twofactor as tf
from src.core.auth.managers.twofactor import TwoFactorMixin
from src.core.database.cache import rate_limit as rl_mod


class _GarbageResultClient:
    """Available client whose script returns an unreadable result."""

    def __init__(self, result):
        self._result = result
        self.calls: list = []

    def eval_lua(self, *args, **kwargs):
        self.calls.append("eval_lua")
        return self._result


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    monkeypatch.delenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", raising=False)
    with rl_mod._mem_rate_limits_lock:
        rl_mod._mem_rate_limits.clear()
    tf.clear_twofa_attempts()
    yield
    with rl_mod._mem_rate_limits_lock:
        rl_mod._mem_rate_limits.clear()
    tf.clear_twofa_attempts()


@pytest.mark.parametrize(
    "result", [None, "not-a-number", 1.5, 0.5, 2.9, float("inf"), float("nan")]
)
def test_check_rate_limit_unreadable_result_denies_without_local_write(
    monkeypatch, result
) -> None:
    client = _GarbageResultClient(result)
    monkeypatch.setattr(rl_mod, "get_client", lambda: client)
    monkeypatch.setattr(rl_mod, "is_available", lambda: True)

    # token_verify: is a fail-closed namespace, so denial is deterministic
    # regardless of the operator fail-open override.
    allowed, remaining = rl_mod.check_rate_limit("token_verify:203.0.113.7", 5, 60)

    assert (allowed, remaining) == (False, 0)
    assert client.calls == ["eval_lua"]
    with rl_mod._mem_rate_limits_lock:
        assert dict(rl_mod._mem_rate_limits) == {}


@pytest.mark.parametrize(
    "result", [None, "not-a-number", 1.5, 0.5, 2.9, float("inf"), float("nan")]
)
def test_2fa_unreadable_result_denies_without_local_write(monkeypatch, result) -> None:
    client = _GarbageResultClient(result)
    import src.core.database.valkey_client as vc

    monkeypatch.setattr(vc, "get_client", lambda: client)
    monkeypatch.setattr(vc, "is_available", lambda: True)

    with pytest.raises(TwoFactorInvalidError):
        TwoFactorMixin._check_and_record_2fa_attempt(
            None, 999, max_attempts=5, window_seconds=60
        )

    assert client.calls == ["eval_lua"]
    assert tf._TWOFA_ATTEMPTS == {}


@pytest.mark.parametrize(
    "result,expected",
    [
        (1.0, (True, 4)),
        (5.0, (True, 0)),
        (6.0, (False, 0)),
        (1, (True, 4)),
        ("1", (True, 4)),
    ],
)
def test_check_rate_limit_integer_results_unchanged(
    monkeypatch, result, expected
) -> None:
    client = _GarbageResultClient(result)
    monkeypatch.setattr(rl_mod, "get_client", lambda: client)
    monkeypatch.setattr(rl_mod, "is_available", lambda: True)
    assert rl_mod.check_rate_limit("token_verify:203.0.113.7", 5, 60) == expected


@pytest.mark.parametrize("result", [1.5, 0.5, 2.9, float("inf"), float("nan")])
def test_antispam_fractional_counter_denies_without_fallback(
    monkeypatch, result
) -> None:
    client = _GarbageResultClient(result)
    monkeypatch.setattr(detector_mod, "get_client", lambda: client)
    monkeypatch.setattr(detector_mod, "is_available", lambda: True)
    detector_mod.reset_local_windows()
    counter = detector_mod.AtomicWindowCounter()
    # limit=1: int(1.5) == 1 previously allowed; fractional must deny.
    assert counter.record_and_count("dm_rate:1:2", 1000.0, 60, 1) is False
    assert client.calls == ["eval_lua"]
    with detector_mod._LOCAL_WINDOWS_LOCK:
        assert dict(detector_mod._LOCAL_WINDOWS) == {}


@pytest.mark.parametrize(
    "result,limit,expected",
    [(1.0, 1, True), (2.0, 1, False), (1, 1, True), ("1", 1, True)],
)
def test_antispam_integer_counter_verdicts_unchanged(
    monkeypatch, result, limit, expected
) -> None:
    client = _GarbageResultClient(result)
    monkeypatch.setattr(detector_mod, "get_client", lambda: client)
    monkeypatch.setattr(detector_mod, "is_available", lambda: True)
    counter = detector_mod.AtomicWindowCounter()
    assert counter.record_and_count("dm_rate:1:2", 1000.0, 60, limit) is expected


@pytest.mark.parametrize("result", [1.5, 0.5, float("inf"), float("nan")])
def test_2fa_fractional_counter_denies_without_local_write(monkeypatch, result) -> None:
    client = _GarbageResultClient(result)
    import src.core.database.valkey_client as vc

    monkeypatch.setattr(vc, "get_client", lambda: client)
    monkeypatch.setattr(vc, "is_available", lambda: True)

    # max_attempts=1: int(1.5) == 1 previously allowed; fractional must deny.
    with pytest.raises(TwoFactorInvalidError):
        TwoFactorMixin._check_and_record_2fa_attempt(
            None, 999, max_attempts=1, window_seconds=60
        )

    assert client.calls == ["eval_lua"]
    assert tf._TWOFA_ATTEMPTS == {}


@pytest.mark.parametrize(
    "result,max_attempts,denied",
    [(1.0, 1, False), (2.0, 1, True), (1, 1, False), ("1", 1, False)],
)
def test_2fa_integer_counter_verdicts_unchanged(
    monkeypatch, result, max_attempts, denied
) -> None:
    client = _GarbageResultClient(result)
    import src.core.database.valkey_client as vc

    monkeypatch.setattr(vc, "get_client", lambda: client)
    monkeypatch.setattr(vc, "is_available", lambda: True)

    if denied:
        with pytest.raises(TwoFactorInvalidError):
            TwoFactorMixin._check_and_record_2fa_attempt(
                None, 999, max_attempts=max_attempts, window_seconds=60
            )
    else:
        TwoFactorMixin._check_and_record_2fa_attempt(
            None, 999, max_attempts=max_attempts, window_seconds=60
        )
    assert client.calls == ["eval_lua"]
    assert tf._TWOFA_ATTEMPTS == {}
