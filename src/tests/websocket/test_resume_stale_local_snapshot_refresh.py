"""RESUME must read the freshest session snapshot, not a stale local copy.

A gateway session outlives its socket, so a worker keeps its local
``Session`` after the client RESUMEs on a sibling. ``get_session`` used to
return that local copy unconditionally, even when the shared
``gateway:session:<id>`` record had advanced. RESUME then replayed the stale
buffer, set ``sequence`` from a stale baseline (dropping the sibling's
frames), and its persist always lost the version compare-and-set -- so the
session could never be published from that worker again.

The opposite direction matters too: a locally fresh copy must not outlive a
shared record that has expired, and a locally timed-out copy must not hide a
shared record that is still resumable.

Entirely in-process: a stub Valkey client models the CAS script atomically.
"""

from __future__ import annotations

import json
import time

import pytest

import src.api.websocket.session as session_mod
from src.api.websocket.connection import Connection
from src.api.websocket.session import Session, SessionManager

pytestmark = pytest.mark.unit

SID = "deadbeefdeadbeef"
USER = 4242


class _CasClient:
    """In-process Valkey double with an atomic version-guarded SET script."""

    worker_id = "stub-worker"

    def __init__(self):
        self.store: dict = {}

    def get(self, key):
        return self.store.get(key)

    def get_json(self, key):
        raw = self.store.get(key)
        return json.loads(raw) if raw is not None else None

    def set_json(self, key, value, ttl=None):
        self.store[key] = json.dumps(value, separators=(",", ":"))
        return True

    def eval_lua(self, script, keys=None, args=None):
        key = keys[0]
        expected = int(args[0])
        payload = args[2]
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
        return 1


def _wire(monkeypatch, client):
    monkeypatch.setattr(session_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(session_mod, "get_valkey_client", lambda: client)
    return SessionManager()


def _connection(mgr):
    return Connection(
        websocket=None,
        connection_id=mgr.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )


def _seed(
    client,
    mgr,
    *,
    version,
    sequence,
    events,
    last_activity=None,
    created_at=None,
):
    payload = {
        "session_id": SID,
        "user_id": USER,
        "sequence": sequence,
        "intents": 1,
        "created_at_epoch": created_at if created_at is not None else time.time(),
        "last_activity_epoch": (
            last_activity if last_activity is not None else time.time()
        ),
        "replay_events": events,
        "v": version,
    }
    client.store[mgr._session_key(SID)] = json.dumps(payload, separators=(",", ":"))


def test_resume_on_stale_worker_replays_newer_sibling_events(monkeypatch):
    """A local copy older than the shared record must not shadow it."""
    client = _CasClient()
    mgr = _wire(monkeypatch, client)
    _seed(client, mgr, version=1, sequence=1, events=[{"s": 1, "t": "BASE"}])

    stale = mgr.get_session(SID)  # this worker caches v1
    assert stale is not None and stale.shared_version == 1

    sibling = mgr._load_shared_session(SID)  # a sibling hydrates v1
    sibling.add_replay_event({"s": 2, "t": "SIBLING"})
    sibling.sequence = 2
    mgr._persist_session(sibling)  # ... and publishes v2
    assert sibling.shared_version == 2

    conn = _connection(mgr)
    mgr.add_connection(conn)
    resumed = mgr.resume_session(conn, SID, 1)  # RESUME lands on the stale worker
    assert resumed is not None
    assert resumed.sequence >= 2
    assert [event.get("t") for event in mgr.get_replay_events(SID, 1)] == ["SIBLING"]


def test_resume_rejects_locally_fresh_copy_when_shared_expired(monkeypatch):
    """A locally fresh copy must not outlive an expired shared record."""
    client = _CasClient()
    mgr = _wire(monkeypatch, client)
    _seed(
        client,
        mgr,
        version=2,
        sequence=5,
        events=[{"s": 5, "t": "BASE"}],
        last_activity=time.time() - 3600,
    )
    local = Session(session_id=SID, user_id=USER, sequence=5, shared_version=1)
    local.last_activity = time.monotonic()
    local.last_activity_epoch = time.time()
    mgr._sessions[SID] = local

    assert mgr.can_resume_session(SID, USER) is False
    conn = _connection(mgr)
    mgr.add_connection(conn)
    assert mgr.resume_session(conn, SID, 5) is None


def test_resume_uses_fresh_shared_record_when_local_copy_timed_out(monkeypatch):
    """A locally timed-out copy must not hide a still-resumable shared record."""
    client = _CasClient()
    mgr = _wire(monkeypatch, client)
    _seed(client, mgr, version=2, sequence=5, events=[{"s": 5, "t": "BASE"}])
    local = Session(session_id=SID, user_id=USER, sequence=5, shared_version=1)
    local.last_activity = time.monotonic() - 3600
    local.last_activity_epoch = time.time() - 3600
    mgr._sessions[SID] = local

    assert mgr.can_resume_session(SID, USER) is True

    conn = _connection(mgr)
    mgr.add_connection(conn)
    resumed = mgr.resume_session(conn, SID, 4)
    assert resumed is not None
    assert resumed.shared_version == 3  # v2 read back, then published as v3
    assert [event.get("t") for event in mgr.get_replay_events(SID, 4)] == ["BASE"]


def test_merge_dedupes_local_frames_already_in_shared_snapshot(monkeypatch):
    """Overlapping local frames are not appended twice to the replay buffer.

    The shared snapshot is authoritative up to its high-water mark. A local
    copy can hold frames at or below that mark (recorded before a sibling's
    write won) plus genuinely newer ones; only the newer ones may be appended,
    or RESUME would replay the same sequence number twice.
    """
    client = _CasClient()
    mgr = _wire(monkeypatch, client)
    _seed(
        client,
        mgr,
        version=1,
        sequence=3,
        events=[
            {"s": 1, "t": "BASE"},
            {"s": 2, "t": "BASE"},
            {"s": 3, "t": "BASE"},
        ],
    )

    local = mgr.get_session(SID)
    assert local is not None
    local.add_replay_event({"s": 4, "t": "LOCAL-DUP"})
    local.add_replay_event({"s": 5, "t": "LOCAL-NEW"})
    local.sequence = 5

    sibling = mgr._load_shared_session(SID)  # hydrates v1
    assert sibling is not None
    sibling.add_replay_event({"s": 4, "t": "SIBLING"})
    sibling.sequence = 4
    mgr._persist_session(sibling)  # ... and publishes v2
    assert sibling.shared_version == 2

    conn = _connection(mgr)
    mgr.add_connection(conn)
    resumed = mgr.resume_session(conn, SID, 0)
    assert resumed is not None

    events = mgr.get_replay_events(SID, 0)
    sequences = [event["s"] for event in events]
    assert sequences == [1, 2, 3, 4, 5]
    assert len(sequences) == len(set(sequences))
    # The shared copy wins for the overlapping sequence; the newer local
    # frame is preserved.
    by_sequence = {event["s"]: event["t"] for event in events}
    assert by_sequence[4] == "SIBLING"
    assert by_sequence[5] == "LOCAL-NEW"


def _count_shared_decodes(monkeypatch):
    """Record every bounded decode of a shared session snapshot."""
    calls = []
    original = session_mod.decode_shared_session

    def counting(raw):
        calls.append(raw)
        return original(raw)

    monkeypatch.setattr(session_mod, "decode_shared_session", counting)
    return calls


def _count_shared_gets(client):
    """Record every raw GET issued for a shared session snapshot."""
    gets = []
    original = client.get

    def counting(key):
        gets.append(key)
        return original(key)

    client.get = counting
    return gets


def test_resume_decodes_shared_snapshot_once_when_unchanged(monkeypatch):
    """The RESUME freshness barrier re-reads but must not re-decode.

    ``can_resume_session`` refreshes the shared snapshot and
    ``resume_session`` refreshes again right before mutating (the barrier
    that catches a sibling write in between). When nothing changed, the
    second read used to pay for a full ``json.loads`` plus the bounded
    shape walk of the entire snapshot only to discard the result. Identical
    raw bytes prove the record did not advance, so the decode is skipped
    while the GET (and therefore the barrier) stays.
    """
    client = _CasClient()
    mgr = _wire(monkeypatch, client)
    _seed(client, mgr, version=1, sequence=1, events=[{"s": 1, "t": "BASE"}])
    decodes = _count_shared_decodes(monkeypatch)
    gets = _count_shared_gets(client)

    conn = _connection(mgr)
    mgr.add_connection(conn)
    assert mgr.can_resume_session(SID, USER) is True
    resumed = mgr.resume_session(conn, SID, 1)

    assert resumed is not None
    assert len(gets) == 2, gets
    assert len(decodes) == 1, decodes

    # The CAS write recorded the digest of the snapshot it published, so the
    # next refresh of those same bytes is decode-free too.
    assert mgr.get_session(SID, refresh=True) is resumed
    assert len(decodes) == 1, decodes
    assert len(gets) == 3, gets


def test_resume_decodes_advanced_shared_snapshot_and_merges(monkeypatch):
    """A sibling write between the two refreshes is still decoded and merged.

    The digest shortcut only skips a decode when the raw snapshot is
    byte-identical; an advanced record must take the normal decode + merge
    path or its replay frames would be lost.
    """
    client = _CasClient()
    mgr = _wire(monkeypatch, client)
    _seed(client, mgr, version=1, sequence=1, events=[{"s": 1, "t": "BASE"}])
    conn = _connection(mgr)
    mgr.add_connection(conn)
    assert mgr.can_resume_session(SID, USER) is True

    decodes = _count_shared_decodes(monkeypatch)
    # A sibling resumes and publishes v2 between the eligibility check and
    # the resume.
    _seed(
        client,
        mgr,
        version=2,
        sequence=2,
        events=[{"s": 1, "t": "BASE"}, {"s": 2, "t": "SIBLING"}],
    )

    resumed = mgr.resume_session(conn, SID, 1)

    assert resumed is not None
    assert len(decodes) == 1, decodes
    assert [event.get("t") for event in mgr.get_replay_events(SID, 1)] == ["SIBLING"]
