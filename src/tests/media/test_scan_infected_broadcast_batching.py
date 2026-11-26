"""Bounded query count for the scan-infected MESSAGE_UPDATE fan-out.

``_broadcast_scan_infected`` used to run ``fetch_one`` on ``msg_messages``
and ``fetch_all`` on ``msg_attachments`` once *per affected message* -- a 2N
read storm when one infected file was referenced by many messages. Both row
sets are now prefetched in bounded ``IN (...)`` chunks, so the query count is
O(ceil(N / _BROADCAST_QUERY_BATCH)) while every emitted MESSAGE_UPDATE keeps
the exact same id / content / live-attachments payload.

The counting DB is a real in-memory SQLite store, so the assertions cover the
SQL shape actually executed as well as the rows returned to the fan-out.
"""

import sqlite3
from types import SimpleNamespace

import pytest

import src.api as api_module
import src.api.websocket as ws_module
from src.core.media._scanning import _BROADCAST_QUERY_BATCH, _ScanningMixin

pytestmark = pytest.mark.unit

_CHANNEL_ID = 7777
_SERVER_ID = 8888
_USER_IDS = [11, 12]

_SCHEMA = """
CREATE TABLE msg_messages (
    id INTEGER PRIMARY KEY,
    channel_id INTEGER,
    author_id INTEGER,
    content TEXT,
    created_at INTEGER,
    deleted INTEGER DEFAULT 0
);
CREATE TABLE msg_attachments (
    id INTEGER PRIMARY KEY,
    message_id INTEGER NOT NULL,
    filename TEXT NOT NULL,
    content_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    url TEXT NOT NULL,
    deleted INTEGER DEFAULT 0
);
"""


class _CountingDB:
    """Real SQLite store that records every read (call + normalized SQL)."""

    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)
        self.queries = []
        self.type = "sqlite"

    def execute(self, sql, params=()):
        return self.conn.execute(sql, params)

    def fetch_one(self, sql, params=()):
        self.queries.append(("fetch_one", " ".join(sql.split())))
        row = self.conn.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    def fetch_all(self, sql, params=()):
        self.queries.append(("fetch_all", " ".join(sql.split())))
        return [dict(r) for r in self.conn.execute(sql, params).fetchall()]


class _Scanner(_ScanningMixin):
    def __init__(self, db):
        self._db = db


class _Recorder:
    def __init__(self):
        self.dispatched = []

    async def dispatch_event(self, event, user_ids):
        self.dispatched.append((event, list(user_ids)))


def _wire(monkeypatch):
    recorder = _Recorder()
    servers = SimpleNamespace(
        get_channel=lambda cid, uid: SimpleNamespace(server_id=_SERVER_ID),
        get_member_user_ids=lambda sid: list(_USER_IDS),
        has_permission=lambda uid, sid, perm, cid=None: (
            uid in _USER_IDS and perm == "channels.view" and cid == _CHANNEL_ID
        ),
    )
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: recorder)
    monkeypatch.setattr(api_module, "get_servers", lambda: servers)
    monkeypatch.setattr(api_module, "get_messaging", lambda: None)
    monkeypatch.setattr(api_module, "get_relationships", lambda: None)
    return recorder


def _seed(db, msg_id, content, attachments=()):
    db.execute(
        "INSERT INTO msg_messages (id, channel_id, author_id, content, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (msg_id, _CHANNEL_ID, _USER_IDS[0], content, 1_700_000_000_000),
    )
    for att_id, filename, deleted in attachments:
        db.execute(
            "INSERT INTO msg_attachments "
            "(id, message_id, filename, content_type, size, url, deleted) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (att_id, msg_id, filename, "text/plain", 10,
             "/media/" + filename, deleted),
        )


def _run(scanner, db, ids):
    db.queries.clear()
    scanner._broadcast_scan_infected(set(ids), channel_id=_CHANNEL_ID)
    return list(db.queries)


def test_scan_infected_broadcast_query_count_is_bounded(monkeypatch):
    recorder = _wire(monkeypatch)
    db = _CountingDB()
    scanner = _Scanner(db)

    small_ids = list(range(1, 6))
    large_ids = list(range(1, 2 * _BROADCAST_QUERY_BATCH + 8))
    for i in large_ids:
        _seed(db, i, "content-" + str(i), [(10_000 + i, "f%d.txt" % i, 0)])

    q_small = _run(scanner, db, small_ids)
    small_dispatched = len(recorder.dispatched)
    recorder.dispatched.clear()
    q_large = _run(scanner, db, large_ids)

    # Constant budget for both audiences; never the old 2*N (10 and 416).
    assert len(q_small) <= 4, q_small
    expected_large = 2 * (
        (len(large_ids) + _BROADCAST_QUERY_BATCH - 1) // _BROADCAST_QUERY_BATCH
    )
    assert len(q_large) <= expected_large, (len(q_large), expected_large)
    assert len(q_large) < 2 * len(large_ids), len(q_large)
    assert small_dispatched == len(small_ids)
    assert len(recorder.dispatched) == len(large_ids)
    # Every read is a batched IN(...) query, not a per-id equality lookup.
    assert all(" IN (" in sql for _, sql in q_large), q_large


def test_scan_infected_broadcast_payload_parity(monkeypatch):
    recorder = _wire(monkeypatch)
    db = _CountingDB()
    scanner = _Scanner(db)

    _seed(db, 1, "first", [(101, "a.txt", 0), (102, "gone.txt", 1),
                           (103, "b.txt", 0)])
    _seed(db, 2, "second")
    _seed(db, 3, "third", [(104, "c.txt", 0)])
    # 999 has no msg_messages row -> skipped, like the old fetch_one+continue.

    queries = _run(scanner, db, [1, 2, 3, 999])
    assert len(queries) <= 4, queries

    assert len(recorder.dispatched) == 3
    by_id = {ev.data["id"]: (ev, users) for ev, users in recorder.dispatched}
    assert set(by_id) == {"1", "2", "3"}

    e1, users = by_id["1"]
    assert users == _USER_IDS
    assert e1.data["content"] == "first"
    assert [a["filename"] for a in e1.data["attachments"]] == ["a.txt", "b.txt"]
    assert {a["id"] for a in e1.data["attachments"]} == {"101", "103"}
    assert e1.data["server_id"] == str(_SERVER_ID)

    assert by_id["2"][0].data["content"] == "second"
    assert by_id["2"][0].data["attachments"] == []
    assert [a["filename"] for a in by_id["3"][0].data["attachments"]] == ["c.txt"]
