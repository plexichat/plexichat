"""Scheduled-message channel gate must reuse the srv_channels row it loaded.

``_assert_channel_post_access`` resolves the authoritative ``srv_channels`` row
by conversation id and then used to call ``servers.get_channel(channel_id,
user_id)`` purely as a visibility gate. ``get_channel`` re-reads that identical
row via ``SELECT * FROM srv_channels WHERE id = ? AND deleted = 0``, so every
scheduled-message create/dispatch paid two point reads of the same row. The
already-loaded row is now handed to a row-accepting gate that makes the same
membership + ``channels.view`` decision without the second read.
"""

from types import SimpleNamespace

import pytest

import src.api as api
from src.core.messaging.services.scheduled import ScheduledMessageService

pytestmark = [pytest.mark.unit, pytest.mark.messaging]

CONV_ID = 4242
CHANNEL_ID = 100
SERVER_ID = 200
USER_ID = 7


class _CountingDB:
    """Counts point reads of ``srv_channels`` for both query forms."""

    def __init__(self):
        self.channel_reads = []

    def fetch_all(self, query, params=()):
        return []

    def fetch_one(self, query, params=()):
        if "FROM srv_channels" in query:
            self.channel_reads.append((query, tuple(params)))
            if "conversation_id = ? OR id = ?" in query:
                return {"id": CHANNEL_ID, "server_id": SERVER_ID}
            return {"id": CHANNEL_ID, "server_id": SERVER_ID, "deleted": 0}
        return None

    def execute(self, query, params=(), auto_commit=True):
        class _Cursor:
            rowcount = 1
        return _Cursor()


def _servers(db, *, view=True, send=True, timed_out=False, with_row_gate=True):
    """Minimal servers module exposing both the legacy and the row gate."""
    calls = {"get_channel": 0, "row_gate": 0}

    def get_channel(channel_id, user_id):
        calls["get_channel"] += 1
        db.fetch_one(
            "SELECT * FROM srv_channels WHERE id = ? AND deleted = 0", (channel_id,)
        )
        return object() if view else None

    def channel_row_visible(channel_row, user_id):
        calls["row_gate"] += 1
        if not view:
            return False
        return (
            channel_row["id"] == CHANNEL_ID
            and channel_row["server_id"] == SERVER_ID
        )

    mod = SimpleNamespace(
        get_channel=get_channel,
        channel_row_visible=channel_row_visible if with_row_gate else None,
        is_timed_out=lambda uid, sid: timed_out,
        get_permissions=lambda uid, sid, cid: {"messages.send": send},
    )
    return mod, calls


def _service(monkeypatch, db, servers):
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    return ScheduledMessageService(db)


def test_gate_reads_srv_channels_row_once(monkeypatch):
    db = _CountingDB()
    servers, calls = _servers(db)
    _service(monkeypatch, db, servers)._assert_channel_post_access(CONV_ID, USER_ID)

    assert len(db.channel_reads) == 1, db.channel_reads
    assert "conversation_id = ? OR id = ?" in db.channel_reads[0][0]
    # Pre-fix: get_channel re-read the same row (2 reads). Post-fix: the row
    # in hand is reused through the row-accepting gate (1 read).
    assert calls["row_gate"] == 1, calls
    assert calls["get_channel"] == 0, calls


def test_row_gate_still_denies_revoked_view(monkeypatch):
    db = _CountingDB()
    servers, calls = _servers(db, view=False)
    with pytest.raises(PermissionError):
        _service(monkeypatch, db, servers)._assert_channel_post_access(CONV_ID, USER_ID)
    assert len(db.channel_reads) == 1, db.channel_reads
    assert calls["row_gate"] == 1, calls


def test_legacy_servers_module_still_gated(monkeypatch):
    """A stub without the row helper still gets the authoritative gate."""
    db = _CountingDB()
    servers, calls = _servers(db, with_row_gate=False, view=False)
    with pytest.raises(PermissionError):
        _service(monkeypatch, db, servers)._assert_channel_post_access(CONV_ID, USER_ID)
    assert calls["get_channel"] == 1, calls
