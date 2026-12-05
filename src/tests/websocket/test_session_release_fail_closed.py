"""Regression: a failed shared-session delete must not drop local ownership.

Before the fix, SessionManager popped its local ``_sessions`` entry first and
only then deleted the cross-worker record in Valkey. A transient broker error
left the local worker believing the session was retired while Valkey still
held it, so ``get_session`` (here or on a sibling) could rehydrate and resume
it. Local ownership is now conditional on broker delete success. Stubs are
in-process; no real Valkey and no sleeps are used.
"""

from src.api.websocket import session as session_module
from src.api.websocket.session import Session, SessionManager


class _StubValkey:
    """In-process Valkey stand-in: only ``delete`` is exercised here."""

    worker_id = "worker-a"

    def __init__(self):
        self.store = {}
        self.fail_delete = True
        self.delete_calls = 0

    def delete(self, key):
        self.delete_calls += 1
        if self.fail_delete:
            raise OSError("broker unavailable")
        return self.store.pop(key, None) is not None


def _manager(monkeypatch, stub, **kwargs):
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: stub)
    return SessionManager(**kwargs)


def test_remove_session_broker_error_keeps_local_ownership(monkeypatch):
    stub = _StubValkey()
    mgr = _manager(monkeypatch, stub)
    sess = Session(session_id="sid-1", user_id=1, intents=0)
    mgr._sessions["sid-1"] = sess

    assert mgr.remove_session("sid-1") is None
    assert mgr._sessions.get("sid-1") is sess
    assert stub.delete_calls == 1

    stub.fail_delete = False
    assert mgr.remove_session("sid-1") is sess
    assert "sid-1" not in mgr._sessions
    assert stub.delete_calls == 2


def test_cleanup_stale_sessions_broker_error_keeps_local_ownership(monkeypatch):
    stub = _StubValkey()
    mgr = _manager(monkeypatch, stub, session_timeout_ms=1000)
    sess = Session(session_id="sid-2", user_id=2, intents=0)
    sess.last_activity = -1000.0
    mgr._sessions["sid-2"] = sess

    assert mgr.cleanup_stale_sessions() == 0
    assert "sid-2" in mgr._sessions
    assert stub.delete_calls == 1

    stub.fail_delete = False
    assert mgr.cleanup_stale_sessions() == 1
    assert "sid-2" not in mgr._sessions
    assert stub.delete_calls == 2


def test_cap_eviction_broker_error_keeps_local_ownership(monkeypatch):
    stub = _StubValkey()
    mgr = _manager(monkeypatch, stub, max_local_sessions=1)
    warm = Session(session_id="warm", user_id=1, intents=0)
    cold = Session(session_id="cold", user_id=2, intents=0)
    cold.last_activity = warm.last_activity - 100
    mgr._sessions["warm"] = warm
    mgr._sessions["cold"] = cold

    mgr._evict_sessions_if_needed()
    assert "cold" in mgr._sessions
    assert "warm" in mgr._sessions
    assert stub.delete_calls == 1

    stub.fail_delete = False
    mgr._evict_sessions_if_needed()
    assert "cold" not in mgr._sessions
    assert "warm" in mgr._sessions
    assert stub.delete_calls == 2
