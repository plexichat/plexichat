"""Regression: scan-infected MESSAGE_UPDATE fan-out is channel-view scoped.

``_broadcast_scan_infected`` carries raw message ``content`` in a
MESSAGE_UPDATE payload. It used to fan that body out to
``servers.get_member_user_ids(server_id)`` -- the unfiltered
``srv_members.user_id`` projection -- which delivers restricted-channel
message content to every member of the server, including members denied
``channels.view``. Recipients must instead come from the shared, fail-closed
``resolve_channel_event_recipients`` resolver.

The test injects minimal ``src.api`` / ``src.api.websocket`` modules so it does
not inherit whatever app-wide import state a broader suite has wired.
"""

from __future__ import annotations

import sqlite3
import sys
import types
from types import SimpleNamespace

import pytest

import src
from src.core.media._scanning import _ScanningMixin

pytestmark = [pytest.mark.unit, pytest.mark.security]

CHANNEL_ID = 7777
SERVER_ID = 8888
VIEWER_IDS = [11, 12]
HIDDEN_ID = 99
MESSAGE_ID = 1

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


class _DB:
    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)

    def execute(self, sql, params=()):
        return self.conn.execute(sql, params)

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    def fetch_all(self, sql, params=()):
        return [dict(r) for r in self.conn.execute(sql, params).fetchall()]


class _Scanner(_ScanningMixin):
    def __init__(self, db):
        self._db = db


class _Recorder:
    def __init__(self):
        self.dispatched = []

    async def dispatch_event(self, event, user_ids):
        self.dispatched.append((event, list(user_ids)))


@pytest.fixture
def wired(monkeypatch):
    """Wire a server whose hidden member lacks channels.view on the channel."""
    recorder = _Recorder()

    def _has_permission(user_id, server_id, permission, channel_id=None):
        return (
            user_id in VIEWER_IDS
            and server_id == SERVER_ID
            and permission == "channels.view"
            and channel_id == CHANNEL_ID
        )

    servers = SimpleNamespace(
        get_channel=lambda cid, uid: SimpleNamespace(server_id=SERVER_ID),
        # The raw roster still contains HIDDEN_ID: it is NOT an audience.
        get_member_user_ids=lambda sid: list(VIEWER_IDS) + [HIDDEN_ID],
        has_permission=_has_permission,
    )
    fake_api = types.ModuleType("src.api")
    fake_api.get_servers = lambda: servers
    fake_api.get_messaging = lambda: None
    fake_api.get_relationships = lambda: None
    fake_ws = types.ModuleType("src.api.websocket")
    fake_ws.is_setup = lambda: True
    fake_ws.get_dispatcher = lambda: recorder
    # ``import src.api as api_module`` resolves through the parent package
    # attribute when src.api was already imported by another test module, so
    # patch both the sys.modules entry and the parent attribute.
    monkeypatch.setitem(sys.modules, "src.api", fake_api)
    monkeypatch.setitem(sys.modules, "src.api.websocket", fake_ws)
    monkeypatch.setattr(src, "api", fake_api, raising=False)
    return recorder


def _run(wired):
    db = _DB()
    db.execute(
        "INSERT INTO msg_messages "
        "(id, channel_id, author_id, content, created_at) VALUES (?, ?, ?, ?, ?)",
        (MESSAGE_ID, CHANNEL_ID, VIEWER_IDS[0], "secret body", 1_700_000_000_000),
    )
    scanner = _Scanner(db)
    scanner._broadcast_scan_infected({MESSAGE_ID}, channel_id=CHANNEL_ID)
    return wired.dispatched


def test_scan_infected_fanout_excludes_hidden_member(wired):
    dispatched = _run(wired)

    assert len(dispatched) == 1
    event, recipients = dispatched[0]
    assert event.data["content"] == "secret body"
    assert recipients == VIEWER_IDS
    assert HIDDEN_ID not in recipients


def test_scan_infected_fanout_fails_closed_without_permission_api(wired, monkeypatch):
    servers = wired  # keep fixture alive
    fake_api = sys.modules["src.api"]
    fake_api.get_servers = lambda: SimpleNamespace(
        get_channel=lambda cid, uid: SimpleNamespace(server_id=SERVER_ID),
        get_member_user_ids=lambda sid: list(VIEWER_IDS) + [HIDDEN_ID],
        # No has_permission at all -> the resolver must not widen to the roster.
    )
    assert _run(wired) == []
