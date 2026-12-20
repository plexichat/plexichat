"""Tests for the startup presence sweep (sweep_all_offline).

The sweep must be serialized across workers via the distributed lock and
must still clean up ghost rows when no other worker holds the lock
(single-node deployments). It must only reset rows whose liveness lease
(``last_seen``) has expired: a worker joining a live deployment must not
mark users connected to sibling workers offline in the shared store.
"""

import uuid

import pytest

from src.core.presence import UserStatus
from src.core.presence.manager.status import StatusMixin


@pytest.fixture
def manager(modules):
    return modules.presence


def _make_user(auth_manager, pii_gen, tag):
    from src.utils import encryption

    from unittest.mock import patch

    unique = uuid.uuid4().hex[:8]
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return auth_manager.register(
            username=f"sweep_{tag}_{unique}",
            email=f"sweep_{tag}_{unique}@example.com",
            password="TestPass123!",
        )


def _backdate_last_seen(manager, user_id):
    """Age a presence row past the presence timeout (a dead worker's lease)."""
    manager._db.execute(
        "UPDATE pres_presence SET last_seen = ? WHERE user_id = ?",
        (0, user_id),
    )


def test_sweep_resets_stale_rows_to_offline(manager, auth_manager, pii_gen):
    user = _make_user(auth_manager, pii_gen, "live")
    manager.set_status(user.id, UserStatus.ONLINE)
    assert manager.get_status(user.id) is UserStatus.ONLINE

    _backdate_last_seen(manager, user.id)
    swept = manager.sweep_all_offline()

    assert swept >= 1
    assert manager.get_status(user.id) is UserStatus.OFFLINE


def test_sweep_leaves_live_sibling_rows_and_index_alone(
    manager, auth_manager, pii_gen, monkeypatch
):
    """A joining worker's sweep must not clobber live siblings.

    The live user's row has a fresh ``last_seen`` (their sibling connection
    keeps heartbeating), so the sweep leaves the row ONLINE, keeps them in
    the shared ``presence:online_users`` SET, and never deletes the whole
    shared index key. Only the stale user's state is cleared.
    """
    import src.core.presence.manager.status as status_mod

    live_user = _make_user(auth_manager, pii_gen, "sibling")
    stale_user = _make_user(auth_manager, pii_gen, "ghost")
    manager.set_status(live_user.id, UserStatus.ONLINE)
    manager.set_status(stale_user.id, UserStatus.ONLINE)
    _backdate_last_seen(manager, stale_user.id)

    class _FakeClient:
        def __init__(self):
            self.online = {str(live_user.id), str(stale_user.id)}
            self.deleted = []

        def acquire_lock(self, key, timeout=5.0, lock_timeout=15000):
            return "token-123"

        def release_lock(self, key, token):
            return True

        def srem(self, key, *values):
            assert key == "presence:online_users"
            for value in values:
                self.online.discard(value)
            return len(values)

        def delete(self, key):
            self.deleted.append(key)
            return 1

    fake = _FakeClient()
    monkeypatch.setattr(status_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(status_mod, "get_valkey_client", lambda: fake)

    count = StatusMixin.sweep_all_offline(manager)

    assert count == 1
    assert manager.get_status(live_user.id) is UserStatus.ONLINE
    assert manager.get_status(stale_user.id) is UserStatus.OFFLINE
    assert fake.online == {str(live_user.id)}
    assert "presence:online_users" not in fake.deleted
    assert f"presence:{stale_user.id}" in fake.deleted
    assert f"presence:focus:{stale_user.id}" in fake.deleted
    assert f"presence:{live_user.id}" not in fake.deleted


def test_sweep_clears_shared_state_only_for_users_it_actually_swept(
    manager, auth_manager, pii_gen, monkeypatch
):
    """A sibling heartbeat spliced between the sweep SELECT and UPDATE.

    Both rows are stale at SELECT time, so both land in the snapshot. The
    live sibling heartbeats (fresh ``last_seen``) before the guarded UPDATE
    runs, so only the ghost row is swept (rowcount 1 of 2). The shared-state
    cleanup must then clear only the ghost: the revived sibling keeps its
    ``presence:online_users`` membership and its presence/focus snapshots,
    exactly as its DB row keeps its live status.
    """
    import src.core.presence.manager.status as status_mod

    live_user = _make_user(auth_manager, pii_gen, "revived")
    stale_user = _make_user(auth_manager, pii_gen, "ghost2")
    manager.set_status(live_user.id, UserStatus.ONLINE)
    manager.set_status(stale_user.id, UserStatus.ONLINE)
    _backdate_last_seen(manager, live_user.id)
    _backdate_last_seen(manager, stale_user.id)

    class _FakeClient:
        def __init__(self):
            self.online = {str(live_user.id), str(stale_user.id)}
            self.deleted = []

        def acquire_lock(self, key, timeout=5.0, lock_timeout=15000):
            return "token-123"

        def release_lock(self, key, token):
            return True

        def srem(self, key, *values):
            assert key == "presence:online_users"
            for value in values:
                self.online.discard(value)
            return len(values)

        def delete(self, key):
            self.deleted.append(key)
            return 1

    fake = _FakeClient()
    monkeypatch.setattr(status_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(status_mod, "get_valkey_client", lambda: fake)

    # Splice the sibling heartbeat between the sweep's snapshot SELECT and
    # its guarded UPDATE: revive the live row just before the UPDATE runs.
    original_execute = manager._db.execute
    spliced = []

    def _execute_with_sibling_heartbeat(sql, params=None, **kwargs):
        if not spliced and sql.startswith("UPDATE pres_presence SET status"):
            spliced.append(True)
            original_execute(
                "UPDATE pres_presence SET last_seen = ? WHERE user_id = ?",
                (manager._get_timestamp(), live_user.id),
            )
        return original_execute(sql, params, **kwargs)

    # monkeypatch, not a bare attribute assignment: the sweep's db handle is
    # shared with the session fixtures, so a leaked wrapper made every later
    # ``execute(auto_commit=...)`` call fail once the suite ran out of order.
    monkeypatch.setattr(manager._db, "execute", _execute_with_sibling_heartbeat)

    count = StatusMixin.sweep_all_offline(manager)

    assert spliced == [True]
    assert count == 1
    assert manager.get_status(live_user.id) is UserStatus.ONLINE
    assert manager.get_status(stale_user.id) is UserStatus.OFFLINE
    # Only the actually-swept ghost lost shared state.
    assert fake.online == {str(live_user.id)}
    assert f"presence:{stale_user.id}" in fake.deleted
    assert f"presence:focus:{stale_user.id}" in fake.deleted
    assert f"presence:{live_user.id}" not in fake.deleted
    assert f"presence:focus:{live_user.id}" not in fake.deleted


def test_sweep_skipped_when_lock_held_elsewhere(manager, monkeypatch):
    """When another worker holds the distributed lock, this worker must NOT
    touch any rows (returns 0) and must not release a lock it doesn't own."""
    import src.core.presence.manager.status as status_mod

    released = []
    acquired = []

    class _FakeClient:
        def acquire_lock(self, key, timeout=5.0, lock_timeout=15000):
            acquired.append(key)
            return None  # lock busy

        def release_lock(self, key, token):
            released.append((key, token))
            return True

    monkeypatch.setattr(status_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(status_mod, "get_valkey_client", lambda: _FakeClient())

    count = StatusMixin.sweep_all_offline(manager)

    assert count == 0
    assert acquired == ["presence:startup_sweep"]
    assert released == []


def test_sweep_runs_and_releases_lock_when_acquired(
    manager, auth_manager, pii_gen, monkeypatch
):
    """Single-node path: lock is free, ghost rows are wiped, lock released."""
    import src.core.presence.manager.status as status_mod

    released = []

    class _FakeClient:
        def acquire_lock(self, key, timeout=5.0, lock_timeout=15000):
            return "token-123"

        def release_lock(self, key, token):
            released.append((key, token))
            return True

    monkeypatch.setattr(status_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(status_mod, "get_valkey_client", lambda: _FakeClient())

    user = _make_user(auth_manager, pii_gen, "dnd")
    manager.set_status(user.id, UserStatus.DND)
    _backdate_last_seen(manager, user.id)

    count = StatusMixin.sweep_all_offline(manager)

    assert count >= 1
    assert manager.get_status(user.id) is UserStatus.OFFLINE
    assert released == [("presence:startup_sweep", "token-123")]


def test_sweep_resets_far_future_rows_to_offline(manager, auth_manager, pii_gen):
    """A peer stamp beyond the skew horizon is corrupt, not proof of life.

    ``last_seen`` is the per-member lease the sweep uses to spare live
    siblings. A far-future value never satisfies ``last_seen < cutoff``, so a
    crashed worker's row would survive every startup sweep while its ghost
    stayed in the shared online index.
    """
    user = _make_user(auth_manager, pii_gen, "future")
    manager.set_status(user.id, UserStatus.ONLINE)
    manager._db.execute(
        "UPDATE pres_presence SET last_seen = ? WHERE user_id = ?",
        (manager._get_timestamp() + 10**12, user.id),
    )

    swept = manager.sweep_all_offline()

    assert swept >= 1
    assert manager.get_status(user.id) is UserStatus.OFFLINE
