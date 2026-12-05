"""Session eviction batches local drops under one lock acquisition."""

from src.api.websocket import session as session_mod
from src.api.websocket.session import Session, SessionManager


class _CountingLock:
    """Wrap a real lock and count context-manager acquisitions."""

    def __init__(self, inner):
        self._inner = inner
        self.enters = 0

    def __enter__(self):
        self.enters += 1
        self._inner.acquire()
        return self._inner

    def __exit__(self, exc_type, exc, tb):
        self._inner.release()
        return False


def _manager(cap):
    return SessionManager(session_timeout_ms=60000, max_local_sessions=cap)


def _stale(sid):
    sess = Session(session_id=sid, user_id=1, connection_id="gone")
    sess.last_activity -= 10_000
    sess.last_activity_epoch -= 10_000
    return sess


def _prepare(monkeypatch, cap, delete):
    monkeypatch.setattr(session_mod, "valkey_available", lambda: False)
    mgr = _manager(cap)
    mgr._sessions.update({f"s{i}": _stale(f"s{i}") for i in range(5)})
    monkeypatch.setattr(mgr, "_delete_shared_session", delete)
    counting = _CountingLock(mgr._lock)
    mgr._lock = counting
    return mgr, counting


def test_eviction_uses_one_batch_lock(monkeypatch):
    mgr, counting = _prepare(monkeypatch, 1, lambda sid: True)
    mgr._evict_sessions_if_needed()
    # One acquisition to select targets, one for the batched local drops.
    assert counting.enters == 2
    assert len(mgr._sessions) == 1


def test_eviction_failed_shared_delete_keeps_local(monkeypatch):
    mgr, counting = _prepare(monkeypatch, 1, lambda sid: sid != "s1")
    mgr._evict_sessions_if_needed()
    assert counting.enters == 2
    assert "s1" in mgr._sessions
    assert len(mgr._sessions) == 2


def test_eviction_identity_guard_skips_replaced_session(monkeypatch):
    state = {}

    def delete(sid):
        if sid == "s1":
            state["replacement"] = _stale("s1")
            mgr._sessions["s1"] = state["replacement"]
        return True

    monkeypatch.setattr(session_mod, "valkey_available", lambda: False)
    mgr = _manager(1)
    mgr._sessions.update({f"s{i}": _stale(f"s{i}") for i in range(5)})
    monkeypatch.setattr(mgr, "_delete_shared_session", delete)
    counting = _CountingLock(mgr._lock)
    mgr._lock = counting

    mgr._evict_sessions_if_needed()
    assert counting.enters == 2
    assert mgr._sessions.get("s1") is state["replacement"]
