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


class _SplicingValkey(_StubValkey):
    """Stub whose delete splices a concurrent refresh/resume for another
    session into the first shared delete (broker I/O latency window)."""

    def __init__(self, splice):
        super().__init__()
        self.fail_delete = False
        self._splice = splice
        self._spliced = False

    def delete(self, key):
        if not self._spliced:
            self._spliced = True
            self._splice()
        return super().delete(key)


def _stale_pair(monkeypatch, splice):
    stub = _SplicingValkey(splice)
    mgr = _manager(monkeypatch, stub, session_timeout_ms=1000)
    sess_a = Session(session_id="sid-a", user_id=1, intents=0)
    sess_a.last_activity = -1000.0
    sess_b = Session(session_id="sid-b", user_id=2, intents=0)
    sess_b.last_activity = -1000.0
    mgr._sessions["sid-a"] = sess_a
    mgr._sessions["sid-b"] = sess_b
    return mgr, stub, sess_a, sess_b


def test_cleanup_stale_sessions_spares_session_refreshed_after_scan(monkeypatch):
    holder = {}

    def splice():
        holder["mgr"]._sessions["sid-b"].update_activity()

    mgr, stub, sess_a, sess_b = _stale_pair(monkeypatch, splice)
    holder["mgr"] = mgr

    assert mgr.cleanup_stale_sessions() == 1
    assert "sid-a" not in mgr._sessions
    assert mgr._sessions.get("sid-b") is sess_b
    # The refreshed session never reached its own shared delete.
    assert stub.delete_calls == 1


def test_cleanup_stale_sessions_spares_session_resumed_after_scan(monkeypatch):
    holder = {}

    def splice():
        mgr = holder["mgr"]
        mgr._sessions["sid-b"].connection_id = "conn-b"
        mgr._connections["conn-b"] = object()

    mgr, stub, sess_a, sess_b = _stale_pair(monkeypatch, splice)
    holder["mgr"] = mgr

    assert mgr.cleanup_stale_sessions() == 1
    assert "sid-a" not in mgr._sessions
    assert mgr._sessions.get("sid-b") is sess_b
    assert stub.delete_calls == 1


def test_cleanup_stale_sessions_spares_session_refreshed_during_own_delete(
    monkeypatch,
):
    # Splice inside sid-b's OWN shared delete: the delete succeeds, but the
    # local pop must re-check idleness instead of dropping a live session.
    stub = _StubValkey()
    stub.fail_delete = False
    mgr = _manager(monkeypatch, stub, session_timeout_ms=1000)
    sess_a = Session(session_id="sid-a", user_id=1, intents=0)
    sess_a.last_activity = -1000.0
    sess_b = Session(session_id="sid-b", user_id=2, intents=0)
    sess_b.last_activity = -1000.0
    mgr._sessions["sid-a"] = sess_a
    mgr._sessions["sid-b"] = sess_b

    real_delete = stub.delete

    def splicing_delete(key):
        if "sid-b" in key:
            sess_b.update_activity()
        return real_delete(key)

    stub.delete = splicing_delete

    assert mgr.cleanup_stale_sessions() == 1
    assert "sid-a" not in mgr._sessions
    assert mgr._sessions.get("sid-b") is sess_b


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


def _eviction_stale_pair(monkeypatch, splice):
    stub = _SplicingValkey(splice)
    mgr = _manager(monkeypatch, stub, session_timeout_ms=1000, max_local_sessions=1)
    sess_a = Session(session_id="sid-a", user_id=1, intents=0)
    sess_a.last_activity = -1000.0
    sess_a.last_activity_epoch = 1.0
    sess_b = Session(session_id="sid-b", user_id=2, intents=0)
    sess_b.last_activity = -1000.0
    sess_b.last_activity_epoch = 1.0
    warm = Session(session_id="warm", user_id=3, intents=0)
    mgr._sessions["sid-a"] = sess_a
    mgr._sessions["sid-b"] = sess_b
    mgr._sessions["warm"] = warm
    return mgr, stub, sess_a, sess_b, warm


def test_cap_eviction_spares_stale_session_refreshed_after_selection(monkeypatch):
    # Mirrors the cleanup_stale_sessions race: selection snapshots the
    # stale pair, then sid-a's shared delete (Valkey I/O outside the
    # lock) splices a record_event refresh of sid-b. The refreshed
    # session must never reach its own shared delete.
    holder = {}

    def splice():
        holder["mgr"]._sessions["sid-b"].update_activity()

    mgr, stub, sess_a, sess_b, warm = _eviction_stale_pair(monkeypatch, splice)
    holder["mgr"] = mgr

    mgr._evict_sessions_if_needed()
    assert "sid-a" not in mgr._sessions
    assert mgr._sessions.get("sid-b") is sess_b
    assert "warm" in mgr._sessions
    assert stub.delete_calls == 1


def test_cap_eviction_spares_stale_session_resumed_after_selection(monkeypatch):
    holder = {}

    def splice():
        mgr = holder["mgr"]
        mgr._sessions["sid-b"].connection_id = "conn-b"
        mgr._connections["conn-b"] = object()

    mgr, stub, sess_a, sess_b, warm = _eviction_stale_pair(monkeypatch, splice)
    holder["mgr"] = mgr

    mgr._evict_sessions_if_needed()
    assert "sid-a" not in mgr._sessions
    assert mgr._sessions.get("sid-b") is sess_b
    assert "warm" in mgr._sessions
    assert stub.delete_calls == 1


def test_cap_eviction_spares_session_refreshed_during_own_delete(monkeypatch):
    # Splice inside the stale session's OWN shared delete: the delete
    # succeeds, but the local pop must re-check idleness instead of
    # dropping a live session.
    stub = _StubValkey()
    stub.fail_delete = False
    mgr = _manager(monkeypatch, stub, session_timeout_ms=1000, max_local_sessions=1)
    sess = Session(session_id="sid-a", user_id=1, intents=0)
    sess.last_activity = -1000.0
    sess.last_activity_epoch = 1.0
    warm = Session(session_id="warm", user_id=3, intents=0)
    mgr._sessions["sid-a"] = sess
    mgr._sessions["warm"] = warm

    real_delete = stub.delete

    def splicing_delete(key):
        if "sid-a" in key:
            sess.update_activity()
        return real_delete(key)

    stub.delete = splicing_delete

    mgr._evict_sessions_if_needed()
    assert mgr._sessions.get("sid-a") is sess
    assert "warm" in mgr._sessions


def test_remove_session_spares_replacement_swapped_in_before_delete(monkeypatch):
    # The snapshot the caller validated as dead was replaced under the same
    # id (cross-worker hydration) before remove_session ran. The removal is
    # bound to the validated object, so the replacement must neither reach
    # its shared delete nor be popped.
    stub = _StubValkey()
    stub.fail_delete = False
    mgr = _manager(monkeypatch, stub)
    stale = Session(session_id="sid-1", user_id=1, intents=0)
    replacement = Session(session_id="sid-1", user_id=1, intents=0)
    mgr._sessions["sid-1"] = replacement

    assert mgr.remove_session("sid-1", _expected_session=stale) is None
    assert mgr._sessions.get("sid-1") is replacement
    assert stub.delete_calls == 0


def test_remove_session_spares_replacement_swapped_in_during_delete(monkeypatch):
    # Splice inside the shared delete itself: on a legacy (non-CAS) client
    # the delete has already landed, but the local pop must still be bound
    # to the validated snapshot and spare its replacement.
    stub = _StubValkey()
    stub.fail_delete = False
    mgr = _manager(monkeypatch, stub)
    sess = Session(session_id="sid-1", user_id=1, intents=0)
    replacement = Session(session_id="sid-1", user_id=1, intents=0)
    mgr._sessions["sid-1"] = sess

    real_delete = stub.delete

    def splicing_delete(key):
        mgr._sessions["sid-1"] = replacement
        return real_delete(key)

    stub.delete = splicing_delete

    assert mgr.remove_session("sid-1", _expected_session=sess) is None
    assert mgr._sessions.get("sid-1") is replacement


def test_can_resume_spares_replacement_registered_during_creation_check(
    monkeypatch,
):
    # can_resume_session fetched the stale snapshot and ruled its creation
    # time invalid; a replacement was registered under the same id during
    # that check. The dead-snapshot removal must not delete or pop the
    # replacement.
    stub = _StubValkey()
    stub.fail_delete = False
    mgr = _manager(monkeypatch, stub)
    stale = Session(session_id="sid-1", user_id=1, intents=0)
    replacement = Session(session_id="sid-1", user_id=1, intents=0)
    mgr._sessions["sid-1"] = stale

    def creation_check(_created_at_epoch):
        mgr._sessions["sid-1"] = replacement
        return False

    monkeypatch.setattr(mgr, "_session_creation_valid", creation_check)

    assert mgr.can_resume_session("sid-1", 1) is False
    assert mgr._sessions.get("sid-1") is replacement
    assert stub.delete_calls == 0
