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


@pytest.mark.parametrize("result", [None, "not-a-number"])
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


@pytest.mark.parametrize("result", [None, "not-a-number"])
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
