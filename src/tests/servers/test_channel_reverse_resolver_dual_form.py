"""Runtime regression for the central channel reverse resolver.

``ServerManager.get_channel_by_conversation`` is the membership-agnostic
resolver every channel-alias authorization gate leans on. It used to match
only ``srv_channels.conversation_id``, so passing a channel's own ``id`` (an
alias ``is_participant`` honours and that ``messages_crud`` can persist into a
message's conversation id) made the resolver return ``None`` and the gate
silently skip. This module executes the REAL resolver against a REAL SQLite
table -- no monkeypatched return values -- so both spellings and the
collision-preference guarantee are exercised, not merely asserted in a guard.
"""

from __future__ import annotations

import sqlite3

import pytest

from src.core.servers.manager.base import ServerManager

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _RowDB:
    """Minimal ``fetch_one`` adapter over a real sqlite3 connection."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def fetch_one(self, sql: str, params=()):
        return self.conn.execute(sql, params).fetchone()

    def fetch_all(self, sql: str, params=()):
        return self.conn.execute(sql, params).fetchall()


class _ManagerStub:
    """Only the attribute the resolver method touches: ``self._db``."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._db = _RowDB(conn)


@pytest.fixture
def db():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE srv_channels ("
        "id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, "
        "conversation_id INTEGER, deleted INTEGER DEFAULT 0)"
    )
    yield conn
    conn.close()


def _resolve(db, value):
    return ServerManager.get_channel_by_conversation(_ManagerStub(db), value)


def _resolve_many(db, values):
    return ServerManager.get_channels_by_conversations(_ManagerStub(db), values)


def _add(db, channel_id, conversation_id, server_id, deleted=0):
    db.execute(
        "INSERT INTO srv_channels (id, server_id, conversation_id, deleted) "
        "VALUES (?, ?, ?, ?)",
        (channel_id, server_id, conversation_id, deleted),
    )


def test_resolves_genuine_conversation_id(db):
    """Baseline: the authoritative linked conversation id still resolves."""
    _add(db, 10, 20, 1)
    assert _resolve(db, 20) == {"id": 10, "server_id": 1}


def test_resolves_channel_id_alias(db):
    """A channel's own id is an alias is_participant honours; it must resolve.

    Before the central fix this returned None, which is exactly what let a
    caller skip a miss-as-allow authorization gate by passing the channel id.
    """
    _add(db, 10, 20, 1)
    assert _resolve(db, 10) == {"id": 10, "server_id": 1}


def test_collision_prefers_conversation_id_match(db):
    """A genuine conversation id wins over an unrelated channel's numeric id.

    Channel A links conversation 20; channel B has id 20 but a different
    conversation. Passing 20 must still return A (the old single-form result),
    never B -- otherwise a gate would check the wrong server and could allow a
    caller who lacks permission on the channel they actually addressed.
    """
    _add(db, 10, 20, 1)  # A: conversation_id == 20
    _add(db, 20, 30, 2)  # B: id == 20, different conversation/server
    assert _resolve(db, 20) == {"id": 10, "server_id": 1}


def test_alias_still_resolves_when_no_conversation_match_exists(db):
    """With no linked row for the value, the id branch decides the alias."""
    _add(db, 10, 20, 1)
    _add(db, 20, 30, 2)
    assert _resolve(db, 30) == {"id": 20, "server_id": 2}


def test_deleted_channels_are_not_resolved_in_either_form(db):
    _add(db, 10, 20, 1, deleted=1)
    assert _resolve(db, 10) is None
    assert _resolve(db, 20) is None


def test_unmapped_id_returns_none(db):
    """A genuine DM-style id with no backing channel stays a miss."""
    _add(db, 10, 20, 1)
    assert _resolve(db, 999) is None


def test_bulk_lookup_agrees_with_the_single_lookup(db):
    """The page-wide resolver must return exactly what the per-row one does.

    ``get_recent_chats`` replaced two single lookups per row with this call, so
    any disagreement would change what the read gate authorizes.
    """
    _add(db, 10, 20, 1)  # A: conversation_id == 20
    _add(db, 20, 30, 2)  # B: id == 20, different conversation/server
    _add(db, 40, 50, 3, deleted=1)
    bulk = _resolve_many(db, [10, 20, 30, 50, 999])
    for value in (10, 20, 30, 50, 999):
        assert bulk[value] == _resolve(db, value)
    assert bulk[20] == {"id": 10, "server_id": 1}
    assert bulk[10] == {"id": 10, "server_id": 1}
    assert bulk[30] == {"id": 20, "server_id": 2}
    assert bulk[50] is None  # deleted channel: no backing channel
    assert bulk[999] is None  # genuine DM-style id


def test_bulk_reports_every_requested_id(db):
    """A miss is ``None`` for that id, never a missing key."""
    _add(db, 10, 20, 1)
    bulk = _resolve_many(db, [20, 21, 22])
    assert set(bulk) == {20, 21, 22}
    assert bulk[20] is not None
    assert bulk[21] is None and bulk[22] is None


def test_bulk_ignores_unusable_and_repeated_values(db):
    """Junk cannot raise out of a page read; repeats are answered once."""
    _add(db, 10, 20, 1)
    bulk = _resolve_many(db, [20, 20, None, "x", 20])
    assert bulk == {20: {"id": 10, "server_id": 1}}


def test_bulk_chunks_pages_beyond_the_parameter_bound(db):
    """A page larger than one ``IN`` chunk still resolves every id."""
    for offset in range(300):
        _add(db, 1_000 + offset, 2_000 + offset, 7)
    requested = [2_000 + offset for offset in range(300)]
    bulk = _resolve_many(db, requested)
    assert len(bulk) == 300
    assert all(bulk[value] is not None for value in requested)
    assert bulk[requested[-1]]["server_id"] == 7
