"""Batch the poll listing's conversation -> channel binding reads.

``get_results_bulk`` used to resolve every distinct conversation in a page
with an individual ``get_channel_by_conversation`` probe (plus a
``channel_exists`` probe on reverse misses) before its viewer-scoped
``get_channel`` verdict. Those viewer-independent reads now come from ONE
bounded ``IN`` query per chunk; the verdict stays viewer-specific and any
row the bulk map cannot prove keeps the fail-closed per-row resolver.
"""

import sys
import types

import pytest

from src.core.polls.manager import reading as reading_module
from src.core.polls.manager.reading import _POLL_CHANNEL_BINDING_CHUNK

pytestmark = pytest.mark.polls

USER = 42
CHANNEL_A, CHANNEL_B = 8104, 8105
SERVER = 1
CONV_A, CONV_B, CONV_DM = 8201, 8202, 8203
MSG_A, MSG_B, MSG_DM = 8301, 8302, 8303
POLL_A, POLL_B, POLL_DM = 8401, 8402, 8403


class _DB:
    """Records the one srv_channels IN query and serves poll/channel rows."""

    def __init__(self, poll_rows, channels):
        self._poll_rows = poll_rows
        self._channels = channels
        self.channel_queries = []

    def fetch_all(self, sql, params=()):
        if "srv_channels" in sql:
            self.channel_queries.append((sql, tuple(params)))
            ids = set(params)
            return [
                dict(c)
                for c in self._channels
                if c["id"] in ids or c["conversation_id"] in ids
            ]
        if "poll_polls" in sql:
            return [dict(p) for p in self._poll_rows if p["id"] in params]
        return []


class _Manager:
    def __init__(self, db):
        self._db = db


class _Servers:
    def __init__(self, db, viewable=(), complete=True, reverse=True, probe=True):
        self._db = db
        self._viewable = set(viewable)
        self._setup_complete = complete
        self._reverse = reverse
        self._probe = probe
        self.reverse_calls = []
        self.exists_calls = []
        self.view_calls = []

    def _get_manager(self):
        return _Manager(self._db)

    def get_channel_by_conversation(self, conversation_id):
        self.reverse_calls.append(int(conversation_id))
        if int(conversation_id) == CONV_DM:
            return None  # genuine DM/group: no backing channel
        if self._reverse:
            return {"id": CHANNEL_A, "server_id": SERVER}
        return None

    def channel_exists(self, channel_id):
        self.exists_calls.append(int(channel_id))
        return False

    def get_channel(self, channel_id, user_id):
        self.view_calls.append((int(channel_id), int(user_id)))
        return object() if int(channel_id) in self._viewable else None


class _Messaging:
    def __init__(self, messages):
        self._messages = messages

    def get_messages_by_ids(self, user_id, message_ids):
        return {m.id: m for m in self._messages if m.id in message_ids}


class _Harness(reading_module.ReadingMixin):
    """Bare results reader with just enough state for get_results_bulk."""

    def __init__(self, db, messaging):
        self._db = db
        self._messaging = messaging
        self._poll_read_cache = None

    def _require_messaging(self):
        return self._messaging

    def _row_to_poll(self, row, options=None):
        return types.SimpleNamespace(
            id=int(row["id"]),
            message_id=int(row["message_id"]),
            options=options or [],
            total_votes=None,
        )

    def _can_view_results(self, poll, user_voted):
        return True

    def _results_from_poll(self, poll, votes, user_id):
        return types.SimpleNamespace(id=poll.id, body="ok")


def _wire(monkeypatch, servers):
    monkeypatch.setattr(reading_module, "_get_servers_module", lambda: servers)


def _fixture(viewable, channels=None):
    channels = (
        channels
        if channels is not None
        else [
            {
                "id": CHANNEL_A,
                "server_id": SERVER,
                "conversation_id": CONV_A,
                "deleted": 0,
            },
            {
                "id": CHANNEL_B,
                "server_id": SERVER,
                "conversation_id": CONV_B,
                "deleted": 0,
            },
        ]
    )
    poll_rows = [
        {"id": POLL_A, "message_id": MSG_A},
        {"id": POLL_B, "message_id": MSG_B},
        {"id": POLL_DM, "message_id": MSG_DM},
    ]
    db = _DB(poll_rows, channels)
    messaging = _Messaging(
        [
            types.SimpleNamespace(id=MSG_A, conversation_id=CONV_A),
            types.SimpleNamespace(id=MSG_B, conversation_id=CONV_B),
            types.SimpleNamespace(id=MSG_DM, conversation_id=CONV_DM),
        ]
    )
    servers = _Servers(db, viewable=viewable)
    return db, messaging, servers


def test_one_bounded_binding_query_and_viewer_specific_verdicts(monkeypatch):
    """One IN query for the page, zero per-row probes, one get_channel each."""
    db, messaging, servers = _fixture(viewable={CHANNEL_A, CHANNEL_B})
    _wire(monkeypatch, servers)
    harness = _Harness(db, messaging)

    result = harness.get_results_bulk([POLL_A, POLL_B, POLL_DM], USER)

    # All three rows are returned: two bound channels + a genuine DM.
    assert result[POLL_A] is not None
    assert result[POLL_B] is not None
    assert result[POLL_DM] is not None
    # ONE bounded IN query for the whole page (two bind sets of three ids).
    assert len(db.channel_queries) == 1
    assert len(db.channel_queries[0][1]) == 6
    assert len(db.channel_queries[0][1]) <= 2 * _POLL_CHANNEL_BINDING_CHUNK
    assert "id IN (" in db.channel_queries[0][0]
    assert "conversation_id IN (" in db.channel_queries[0][0]
    # No per-row existence/reverse lookups survive for proven rows.
    assert servers.reverse_calls == []
    assert servers.exists_calls == []
    # Verdicts remain viewer-specific: one get_channel per bound channel,
    # each with the bound channel id and this viewer; the DM has no gate.
    assert servers.view_calls == [(CHANNEL_A, USER), (CHANNEL_B, USER)]


def test_denied_channel_is_still_excluded(monkeypatch):
    """A denied channels.view verdict keeps the row hidden after batching."""
    db, messaging, servers = _fixture(viewable={CHANNEL_A})  # CHANNEL_B denied
    _wire(monkeypatch, servers)

    result = _Harness(db, messaging).get_results_bulk([POLL_A, POLL_B, POLL_DM], USER)

    assert result[POLL_A] is not None
    assert result[POLL_B] is None
    assert result[POLL_DM] is not None
    assert (CHANNEL_B, USER) in servers.view_calls
    assert servers.reverse_calls == []


def test_fail_closed_per_row_fallback_when_bulk_unproven(monkeypatch):
    """Without a DB the original per-row resolver still denies a bad gate."""
    db, messaging, _ = _fixture(viewable=set())
    # No channel_exists method => bulk resolver cannot prove bindings.
    servers = _Servers(db, viewable=set(), reverse=True, probe=False)
    servers.channel_exists = None  # bulk resolver cannot prove bindings
    _wire(monkeypatch, servers)

    result = _Harness(db, messaging).get_results_bulk([POLL_A, POLL_B, POLL_DM], USER)

    assert result[POLL_A] is None
    assert result[POLL_B] is None
    assert result[POLL_DM] is not None
    # The per-row reverse resolver ran for every distinct conversation.
    assert servers.reverse_calls == [CONV_A, CONV_B, CONV_DM]
