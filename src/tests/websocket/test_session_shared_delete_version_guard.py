"""Regression: removing a gateway session must not delete a reclaimed snapshot.

``gateway:session:<id>`` carries a monotonic ``v`` and is written by whichever
worker last resumed/dispatched for the session. Eviction/removal used to issue
an unconditional DEL from a worker holding a stale hydration; if a sibling had
advanced the snapshot in the meantime, that DEL destroyed the successor's
sequence and replay frames. The delete is now version-guarded inside one
atomic script. Everything here is in-process: a stub models the script, with
no live Valkey and no sleeps.
"""

import json
import time

from src.api.websocket import session as session_module
from src.api.websocket.session import Session, SessionManager


class _VersionedDeleteClient:
    """In-process Valkey double implementing the version-guarded DEL script."""

    worker_id = "stale-worker"

    def __init__(self) -> None:
        self.store: dict = {}
        self.delete_calls = 0
        self.scripts: list = []

    def eval_lua(self, script, keys=None, args=None):
        # The production script itself must be used: a stub that merely
        # implements a guard while production calls a different script would
        # prove nothing about the shipped code path.
        if script != session_module._DELETE_SESSION_CAS_SCRIPT:
            raise AssertionError("delete path did not use version-guarded script")
        assert "stored ~= expected" in script
        self.scripts.append(script)
        key = keys[0]
        expected = int(args[0])
        raw = self.store.get(key)
        if raw is None:
            return 1
        doc = json.loads(raw)
        if int(doc.get("v", -1)) != expected:
            return 0
        self.store.pop(key)
        return 1

    def delete(self, key):
        # Unguarded broker delete: if the code ever reaches it, the reclaimed
        # snapshot is destroyed and the test below must notice.
        self.delete_calls += 1
        return self.store.pop(key, None) is not None

    def get(self, key):
        return self.store.get(key)


def _wire(monkeypatch, client):
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: client)
    return SessionManager()


def test_stale_owner_cannot_delete_reclaimed_snapshot(monkeypatch):
    client = _VersionedDeleteClient()
    mgr = _wire(monkeypatch, client)
    key = mgr._session_key("sid")

    # This worker holds a v3 hydration; a sibling resumed and advanced the
    # shared snapshot to v4 with newer sequence/replay frames.
    stale = Session(session_id="sid", user_id=7, shared_version=3)
    mgr._sessions["sid"] = stale
    client.store[key] = json.dumps(
        {"session_id": "sid", "user_id": 7, "v": 4, "replay_events": [{"t": "NEWER"}]}
    )

    assert mgr.remove_session("sid") is None

    # Successor state survived, the unguarded DEL was never handed to the
    # broker, and local ownership was kept so a later retry can decide afresh.
    assert json.loads(client.store[key])["v"] == 4
    assert client.delete_calls == 0
    assert len(client.scripts) == 1
    assert mgr._sessions.get("sid") is stale


def test_current_owner_deletes_its_snapshot(monkeypatch):
    client = _VersionedDeleteClient()
    mgr = _wire(monkeypatch, client)
    key = mgr._session_key("sid")

    sess = Session(session_id="sid", user_id=7, shared_version=4)
    mgr._sessions["sid"] = sess
    client.store[key] = json.dumps({"session_id": "sid", "user_id": 7, "v": 4})

    assert mgr.remove_session("sid") is sess
    assert key not in client.store
    assert client.delete_calls == 0
    assert len(client.scripts) == 1
    assert mgr._sessions.get("sid") is None


def test_expected_snapshot_binding_spares_replacement_owner(monkeypatch):
    # The caller validated a stale v3 snapshot as dead, but the local map
    # now holds the v4 replacement that owns the shared record. The delete
    # is bound to the validated snapshot, so it must fail closed before the
    # broker is touched -- taking the CAS version from the replacement (the
    # old behaviour) would have deleted the v4 record and popped it.
    client = _VersionedDeleteClient()
    mgr = _wire(monkeypatch, client)
    key = mgr._session_key("sid")

    stale = Session(session_id="sid", user_id=7, shared_version=3)
    replacement = Session(session_id="sid", user_id=7, shared_version=4)
    mgr._sessions["sid"] = replacement
    client.store[key] = json.dumps({"session_id": "sid", "user_id": 7, "v": 4})

    assert mgr.remove_session("sid", _expected_session=stale) is None

    assert json.loads(client.store[key])["v"] == 4
    assert client.delete_calls == 0
    assert client.scripts == []
    assert mgr._sessions.get("sid") is replacement


def _refresh_and_persist(client, key, sess, version):
    # A record_event/resume refresh landing on the SAME object, followed by
    # its successful persist: activity is fresh and the shared record has
    # advanced to ``version`` under the validation snapshot's feet.
    sess.update_activity()
    sess.shared_version = version
    client.store[key] = json.dumps(
        {"session_id": sess.session_id, "user_id": sess.user_id, "v": version}
    )


def test_cleanup_pin_spares_session_refreshed_at_delete_entry(monkeypatch):
    # cleanup_stale_sessions revalidated the v3 snapshot as stale, then --
    # before _delete_shared_session read its CAS version -- the same object
    # was refreshed and persisted as v4. The delete must be pinned to the
    # version captured at revalidation, so the CAS refuses instead of
    # re-reading v4 off the mutated snapshot and deleting the live record
    # (leaving a locally spared session whose shared tier is gone for good).
    client = _VersionedDeleteClient()
    mgr = _wire(monkeypatch, client)
    mgr._session_timeout_ms = 1000
    key = mgr._session_key("sid")
    sess = Session(session_id="sid", user_id=7, shared_version=3)
    sess.last_activity = -1000.0
    mgr._sessions["sid"] = sess
    client.store[key] = json.dumps({"session_id": "sid", "user_id": 7, "v": 3})

    real_delete = mgr._delete_shared_session

    def splicing_delete(session_id, **kwargs):
        _refresh_and_persist(client, key, sess, 4)
        return real_delete(session_id, **kwargs)

    monkeypatch.setattr(mgr, "_delete_shared_session", splicing_delete)

    assert mgr.cleanup_stale_sessions() == 0
    assert mgr._sessions.get("sid") is sess
    assert json.loads(client.store[key])["v"] == 4
    assert client.delete_calls == 0
    assert len(client.scripts) == 1


def test_eviction_pin_spares_session_refreshed_at_delete_entry(monkeypatch):
    client = _VersionedDeleteClient()
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: client)
    mgr = SessionManager(session_timeout_ms=1000, max_local_sessions=1)
    key = mgr._session_key("sid")
    sess = Session(session_id="sid", user_id=7, shared_version=3)
    sess.last_activity = -1000.0
    sess.last_activity_epoch = 1.0
    warm = Session(session_id="warm", user_id=8, intents=0)
    mgr._sessions["sid"] = sess
    mgr._sessions["warm"] = warm
    client.store[key] = json.dumps({"session_id": "sid", "user_id": 7, "v": 3})

    real_delete = mgr._delete_shared_session

    def splicing_delete(session_id, **kwargs):
        _refresh_and_persist(client, key, sess, 4)
        return real_delete(session_id, **kwargs)

    monkeypatch.setattr(mgr, "_delete_shared_session", splicing_delete)

    mgr._evict_sessions_if_needed()
    assert mgr._sessions.get("sid") is sess
    assert mgr._sessions.get("warm") is warm
    assert json.loads(client.store[key])["v"] == 4
    assert client.delete_calls == 0
    assert len(client.scripts) == 1


def test_can_resume_timeout_pin_spares_session_refreshed_at_remove(monkeypatch):
    # The timeout branch revalidated idleness under the lock, but a refresh
    # landing before remove_session entered its delete re-read the bumped
    # CAS version off the same object and deleted + popped the now-live
    # session. Pinning the version captured under the lock fails the CAS
    # closed, sparing both tiers (a later resume attempt re-decides).
    client = _VersionedDeleteClient()
    mgr = _wire(monkeypatch, client)
    mgr._session_timeout_ms = 1000
    key = mgr._session_key("sid")
    sess = Session(session_id="sid", user_id=7, shared_version=3)
    sess.last_activity_epoch = time.time() - 100.0
    mgr._sessions["sid"] = sess
    client.store[key] = json.dumps({"session_id": "sid", "user_id": 7, "v": 3})

    real_remove = mgr.remove_session

    def splicing_remove(session_id, **kwargs):
        _refresh_and_persist(client, key, sess, 4)
        return real_remove(session_id, **kwargs)

    monkeypatch.setattr(mgr, "remove_session", splicing_remove)

    assert mgr.can_resume_session("sid", 7) is False
    assert mgr._sessions.get("sid") is sess
    assert json.loads(client.store[key])["v"] == 4
    assert client.delete_calls == 0
    assert len(client.scripts) == 1


def _splicing_creation_check(mgr, client, key, sess):
    real_valid = mgr._session_creation_valid

    def splicing_valid(created_at_epoch, **kwargs):
        verdict = real_valid(created_at_epoch, **kwargs)
        _refresh_and_persist(client, key, sess, 4)
        return verdict

    return splicing_valid


def test_can_resume_creation_pin_spares_session_refreshed_during_check(monkeypatch):
    # The creation-expiry branch read ``session.shared_version`` at the
    # remove_session call site, AFTER the creation check. A refresh+persist
    # landing on the same object during that check bumped the version in
    # place, so the removal re-read v4 and deleted the refreshed record
    # (and popped it) on a snapshot validated at v3. Pinning the version
    # captured under the lock at revalidation fails the CAS closed,
    # sparing both tiers; a later resume attempt re-decides.
    client = _VersionedDeleteClient()
    mgr = _wire(monkeypatch, client)
    key = mgr._session_key("sid")
    sess = Session(session_id="sid", user_id=7, shared_version=3)
    sess.created_at_epoch = 0.0
    mgr._sessions["sid"] = sess
    client.store[key] = json.dumps({"session_id": "sid", "user_id": 7, "v": 3})

    monkeypatch.setattr(
        mgr,
        "_session_creation_valid",
        _splicing_creation_check(mgr, client, key, sess),
    )

    assert mgr.can_resume_session("sid", 7) is False
    assert mgr._sessions.get("sid") is sess
    assert json.loads(client.store[key])["v"] == 4
    assert client.delete_calls == 0
    assert len(client.scripts) == 1


def test_resume_creation_pin_spares_session_refreshed_during_check(monkeypatch):
    # Same gap on the resume_session defense-in-depth branch: the version
    # was re-read after the creation check, so a refresh+persist landing
    # during the check supplied the CAS version that deleted its own
    # refreshed record.
    from types import SimpleNamespace

    client = _VersionedDeleteClient()
    mgr = _wire(monkeypatch, client)
    key = mgr._session_key("sid")
    sess = Session(session_id="sid", user_id=7, shared_version=3)
    sess.created_at_epoch = 0.0
    mgr._sessions["sid"] = sess
    client.store[key] = json.dumps({"session_id": "sid", "user_id": 7, "v": 3})

    monkeypatch.setattr(
        mgr,
        "_session_creation_valid",
        _splicing_creation_check(mgr, client, key, sess),
    )

    connection = SimpleNamespace(connection_id="c2", auth_session_id=None)
    assert mgr.resume_session(connection, "sid", 0) is None
    assert mgr._sessions.get("sid") is sess
    assert json.loads(client.store[key])["v"] == 4
    assert client.delete_calls == 0
    assert len(client.scripts) == 1


def test_decode_creation_check_splice_spares_newer_local(monkeypatch):
    # _decode_shared_session adjudicated the payload version against the
    # local snapshot BEFORE its creation check. A refresh+persist landing
    # on the same local object during that check advanced it past the
    # payload, yet the stale decode was still returned and merged over /
    # installed in place of the newer local object, silently dropping it
    # from the map. Re-adjudicating the version after the creation check
    # fails the stale decode closed; a later fetch re-decides against the
    # v5 record and returns the spared local object.
    client = _VersionedDeleteClient()
    mgr = _wire(monkeypatch, client)
    key = mgr._session_key("sid")
    sess = Session(session_id="sid", user_id=7, shared_version=3)
    mgr._sessions["sid"] = sess
    now = time.time()
    client.store[key] = json.dumps(
        {
            "session_id": "sid",
            "user_id": 7,
            "v": 4,
            "sequence": 1,
            "intents": 1,
            "created_at_epoch": now,
            "last_activity_epoch": now,
            "replay_events": [],
        }
    )

    real_valid = mgr._session_creation_valid

    def splicing_valid(created_at_epoch, **kwargs):
        verdict = real_valid(created_at_epoch, **kwargs)
        _refresh_and_persist(client, key, sess, 5)
        return verdict

    monkeypatch.setattr(mgr, "_session_creation_valid", splicing_valid)

    assert mgr.get_session("sid", refresh=True) is None
    assert mgr._sessions.get("sid") is sess
    assert sess.shared_version == 5
    assert json.loads(client.store[key])["v"] == 5
    assert client.delete_calls == 0


def test_merge_install_spares_local_refreshed_during_merge(monkeypatch):
    # _merge_shared_session adjudicated the shared payload at decode time,
    # then did unbounded merge work (folding local frames via
    # add_replay_event) before unconditionally installing the merged
    # snapshot over the local map entry. A refresh+persist landing on the
    # local object during that work advanced it past the shared payload,
    # yet the stale merged snapshot was still installed in its place,
    # silently dropping the newer local object from the map. Re-adjudicate
    # the version at install time under the lock and spare the newer
    # local object; a later fetch re-decides against the advanced record.
    client = _VersionedDeleteClient()
    mgr = _wire(monkeypatch, client)
    key = mgr._session_key("sid")
    sess = Session(session_id="sid", user_id=7, shared_version=3, sequence=1)
    sess.add_replay_event({"s": 9, "t": "LOCAL"})
    mgr._sessions["sid"] = sess
    now = time.time()
    client.store[key] = json.dumps(
        {
            "session_id": "sid",
            "user_id": 7,
            "v": 4,
            "sequence": 1,
            "intents": 1,
            "created_at_epoch": now,
            "last_activity_epoch": now,
            "replay_events": [],
        }
    )

    real_add = Session.add_replay_event

    def splicing_add(self, event):
        result = real_add(self, event)
        if self is not sess:
            _refresh_and_persist(client, key, sess, 5)
        return result

    monkeypatch.setattr(Session, "add_replay_event", splicing_add)

    assert mgr.get_session("sid", refresh=True) is sess
    assert mgr._sessions.get("sid") is sess
    assert sess.shared_version == 5
    assert json.loads(client.store[key])["v"] == 5
    assert client.delete_calls == 0
