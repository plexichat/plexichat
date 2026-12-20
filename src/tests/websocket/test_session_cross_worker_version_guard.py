"""MULTI-NODE regression: a stale worker cannot clobber a newer session snapshot.

``SessionManager._persist_session`` used to issue a plain SET of a payload
computed from a worker-local Session object (often a stale hydration of the
shared ``gateway:session:<id>`` key). A worker that hydrated before a sibling
write but persisted afterwards rolled back ``sequence`` and dropped the
sibling's replay frames. The snapshot now carries a monotonic version and the
write is a compare-and-set; readers carry and honor that version.

Entirely in-process: a stub Valkey client models the CAS script atomically.
No real Valkey, no sleeps, no wall-clock waits.
"""

from __future__ import annotations

import json
import time

import pytest

import src.api.websocket.session as session_mod
from src.api.websocket.session import Session, SessionManager

pytestmark = pytest.mark.unit


class _CasClient:
    """In-process Valkey double with an atomic version-guarded SET script."""

    worker_id = "stub-worker"

    def __init__(self):
        self.store: dict = {}
        self.writes: list = []

    def get(self, key):
        return self.store.get(key)

    def get_json(self, key):
        raw = self.store.get(key)
        return json.loads(raw) if raw is not None else None

    def set_json(self, key, value, ttl=None):
        self.writes.append(("set_json", key))
        self.store[key] = json.dumps(value, separators=(",", ":"))
        return True

    def eval_lua(self, script, keys=None, args=None):
        # Model the production compare-and-set script atomically. A hook can
        # run a sibling's complete write between our read and our SET.
        key = keys[0]
        expected = int(args[0])
        version = int(args[1])
        payload = args[2]
        ttl = int(args[3])
        hook, self.before_eval = getattr(self, "before_eval", None), None
        if hook is not None:
            hook()
        current = self.store.get(key)
        if current is None:
            current_version = -1
        else:
            doc = json.loads(current)
            if not isinstance(doc, dict) or not isinstance(doc.get("v"), int):
                return 0
            current_version = doc["v"]
        if current_version != expected:
            return 0
        self.store[key] = payload
        self.writes.append(("cas", key, version, ttl))
        return 1


def _wire(monkeypatch, client):
    monkeypatch.setattr(session_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(session_mod, "get_valkey_client", lambda: client)
    return SessionManager()


def _payload(version, events):
    return {
        "session_id": "sid",
        "user_id": 7,
        "sequence": 1,
        "intents": 1,
        "created_at_epoch": time.time(),
        "last_activity_epoch": time.time(),
        "replay_events": events,
        "v": version,
    }


def _seed(client, key, version, events):
    client.store[key] = json.dumps(_payload(version, events), separators=(",", ":"))


def test_stale_worker_cannot_clobber_newer_snapshot(monkeypatch):
    client = _CasClient()
    mgr = _wire(monkeypatch, client)
    key = mgr._session_key("sid")
    _seed(client, key, 1, [{"s": 1, "t": "BASE"}])

    # Both workers hydrate the same version-1 snapshot.
    stale = mgr._load_shared_session("sid")
    fresh = mgr._load_shared_session("sid")
    assert stale is not None and fresh is not None
    assert stale.shared_version == 1 and fresh.shared_version == 1

    # Worker B finishes first: its write advances the shared snapshot to v2.
    fresh.add_replay_event({"s": 2, "t": "NEWER"})
    mgr._persist_session(fresh)
    assert fresh.shared_version == 2

    # Worker A finishes later from its stale v1 snapshot. The guard rejects it
    # rather than rolling back sequence / dropping B's replay frame.
    stale.add_replay_event({"s": 2, "t": "STALE"})
    mgr._persist_session(stale)

    shared = client.get_json(key)
    assert shared["v"] == 2
    assert [event.get("t") for event in shared["replay_events"]] == ["BASE", "NEWER"]
    assert stale.shared_version == 1
    assert all(call[0] == "cas" for call in client.writes)


def test_concurrent_worker_write_inside_cas_is_not_clobbered(monkeypatch):
    client = _CasClient()
    mgr = _wire(monkeypatch, client)
    key = mgr._session_key("sid")
    _seed(client, key, 3, [{"s": 3, "t": "BASE"}])

    stale = mgr._load_shared_session("sid")
    assert stale is not None and stale.shared_version == 3
    stale.add_replay_event({"s": 4, "t": "STALE"})

    def sibling_finishes():
        sibling = mgr._load_shared_session("sid")
        sibling.add_replay_event({"s": 4, "t": "NEWER"})
        mgr._persist_session(sibling)

    client.before_eval = sibling_finishes
    mgr._persist_session(stale)

    shared = client.get_json(key)
    assert shared["v"] == 4
    assert [event.get("t") for event in shared["replay_events"]] == ["BASE", "NEWER"]
    assert stale.shared_version == 3


def test_first_persist_claims_absent_key(monkeypatch):
    client = _CasClient()
    mgr = _wire(monkeypatch, client)
    session = Session(session_id="sid", user_id=7, intents=1)
    mgr._persist_session(session)
    assert session.shared_version == 0
    assert client.get_json(mgr._session_key("sid"))["v"] == 0


def test_reader_refuses_snapshot_older_than_held_version(monkeypatch):
    client = _CasClient()
    mgr = _wire(monkeypatch, client)
    key = mgr._session_key("sid")
    # This worker already holds a v5 snapshot.
    mgr._sessions["sid"] = Session(session_id="sid", user_id=7, shared_version=5)
    _seed(client, key, 4, [{"s": 4, "t": "OLD"}])
    assert mgr._load_shared_session("sid") is None


def test_cross_worker_heal_loser_refused_when_winner_persists_first(
    monkeypatch, mock_websocket
):
    """A divergent cross-worker heal must not take over the winner's session.

    The under-lock origin revalidation in ``resume_session`` serializes
    same-worker presenters, but two workers hold separate locks and
    separate copies of a legacy unbound session. If worker B's presenter
    (login 222) heals and persists the origin during worker A's
    cap-check window, A's presenter (login 111) still sees its stale
    unbound copy under A's lock and would heal it to 111, take over,
    and replay the buffer -- while the shared origin belongs to 222.
    The heal's version CAS is the only witness that can see the
    winner, so a lost CAS must refuse the takeover before the socket
    is identified, and roll the local heal back.
    """
    from src.api.websocket.connection import Connection

    client = _CasClient()
    mgr_a = _wire(monkeypatch, client)
    mgr_b = SessionManager()
    key = mgr_a._session_key("sid")
    _seed(client, key, 1, [])

    loser_session = mgr_a.get_session("sid")
    winner_session = mgr_b.get_session("sid")
    assert loser_session is not None and winner_session is not None
    assert loser_session.auth_session_id is None
    assert winner_session.auth_session_id is None

    winner_conn = Connection(
        websocket=mock_websocket,
        connection_id="winner-conn",
        heartbeat_interval_ms=45000,
    )
    winner_conn.auth_session_id = 222
    mgr_b.add_connection(winner_conn)
    mgr_b.can_user_connect = lambda _user_id: True

    def _winner_resumes_during_loser_cap_check(_user_id):
        assert (
            mgr_b.resume_session(winner_conn, "sid", 0, auth_session_id=222) is not None
        )
        return True

    loser_conn = Connection(
        websocket=mock_websocket,
        connection_id="loser-conn",
        heartbeat_interval_ms=45000,
    )
    loser_conn.auth_session_id = 111
    mgr_a.add_connection(loser_conn)
    mgr_a.can_user_connect = _winner_resumes_during_loser_cap_check

    assert mgr_a.resume_session(loser_conn, "sid", 0, auth_session_id=111) is None

    # The loser socket was never identified or bound to the session.
    assert loser_conn.is_authenticated is False
    assert loser_conn.user_id is None
    assert loser_conn.session_id is None
    # The stale local heal was rolled back, not left as a latent origin
    # a later refresh/merge could resurrect over the winner's binding.
    assert loser_session.auth_session_id is None
    # The winner owns the session, locally and in the shared record.
    assert winner_conn.is_authenticated is True
    assert winner_conn.auth_session_id == 222
    assert winner_session.auth_session_id == 222
    shared = client.get_json(key)
    assert shared["v"] == 2
    assert shared["auth_session_id"] == 222


def test_cross_worker_bound_resume_loser_refused_when_winner_persists_first(
    monkeypatch, mock_websocket
):
    """A bound (non-heal) resume must also lose closed on a lost CAS.

    The heal path publishes before identifying, but a presenter whose
    login already matches the stale local origin took the old path:
    bound/identified first, final persist ignored. If a sibling winner
    resumed and persisted during this presenter's cap-check window, the
    loser still identified its socket and replayed its stale buffer
    while the shared record -- and its live socket -- belonged to the
    winner. Every resume now publishes through the CAS before the
    socket is bound or identified, and a loss refuses the takeover.
    """
    from src.api.websocket.connection import Connection

    client = _CasClient()
    mgr_a = _wire(monkeypatch, client)
    mgr_b = SessionManager()
    key = mgr_a._session_key("sid")
    _seed(client, key, 1, [])
    seeded = client.get_json(key)
    seeded["auth_session_id"] = 111
    client.store[key] = json.dumps(seeded, separators=(",", ":"))

    loser_session = mgr_a.get_session("sid")
    winner_session = mgr_b.get_session("sid")
    assert loser_session is not None and winner_session is not None
    assert loser_session.auth_session_id == 111
    assert winner_session.auth_session_id == 111

    winner_conn = Connection(
        websocket=mock_websocket,
        connection_id="winner-conn",
        heartbeat_interval_ms=45000,
    )
    winner_conn.auth_session_id = 111
    mgr_b.add_connection(winner_conn)
    mgr_b.can_user_connect = lambda _user_id: True

    def _winner_resumes_during_loser_cap_check(_user_id):
        assert (
            mgr_b.resume_session(winner_conn, "sid", 0, auth_session_id=111) is not None
        )
        return True

    loser_conn = Connection(
        websocket=mock_websocket,
        connection_id="loser-conn",
        heartbeat_interval_ms=45000,
    )
    loser_conn.auth_session_id = 111
    mgr_a.add_connection(loser_conn)
    mgr_a.can_user_connect = _winner_resumes_during_loser_cap_check

    assert mgr_a.resume_session(loser_conn, "sid", 0, auth_session_id=111) is None

    # The loser socket was never identified or handed the session.
    assert loser_conn.is_authenticated is False
    assert loser_conn.user_id is None
    assert loser_conn.session_id is None
    # The winner owns the session, locally and in the shared record.
    assert winner_conn.is_authenticated is True
    assert winner_session.auth_session_id == 111
    shared = client.get_json(key)
    assert shared["v"] == 2
    assert shared["auth_session_id"] == 111
    assert shared["connection_id"] == "winner-conn"


def test_create_loser_refused_when_birth_origin_cas_lost(monkeypatch, mock_websocket):
    """``create_session`` must not identify a socket on a lost origin CAS.

    The birth persist is the new session's origin write. If the shared
    record for the generated id already exists under a sibling origin,
    the version CAS refuses this create; identifying anyway would hand
    this socket a session id whose authoritative record belongs to the
    sibling. The create is refused before register/bind/identify and
    the local entry is dropped.
    """
    from src.api.websocket.connection import Connection

    client = _CasClient()
    mgr = _wire(monkeypatch, client)
    mgr.generate_session_id = lambda: "sid"
    key = mgr._session_key("sid")
    _seed(client, key, 3, [])
    seeded = client.get_json(key)
    seeded["user_id"] = 8
    seeded["auth_session_id"] = 999
    client.store[key] = json.dumps(seeded, separators=(",", ":"))

    conn = Connection(
        websocket=mock_websocket,
        connection_id="loser-conn",
        heartbeat_interval_ms=45000,
    )
    conn.auth_session_id = 111
    mgr.add_connection(conn)

    assert mgr.create_session(conn, 7, 1, auth_session_id=111) is None

    assert conn.is_authenticated is False
    assert conn.user_id is None
    assert conn.session_id is None
    assert "sid" not in mgr._sessions
    shared = client.get_json(key)
    assert shared["v"] == 3
    assert shared["user_id"] == 8
    assert shared["auth_session_id"] == 999


@pytest.mark.parametrize("bad", ["5", True, 2.5, None])
def test_corrupt_version_fails_closed(monkeypatch, bad):
    client = _CasClient()
    mgr = _wire(monkeypatch, client)
    key = mgr._session_key("sid")
    payload = _payload(1, [])
    payload["v"] = bad
    client.store[key] = json.dumps(payload, separators=(",", ":"))
    assert mgr._load_shared_session("sid") is None
