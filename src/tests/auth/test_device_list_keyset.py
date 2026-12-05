"""PERF-146: deep ``GET /devices`` pages seek by id instead of walking OFFSET.

``DeviceMixin.get_devices`` used ``ORDER BY id DESC LIMIT ? OFFSET ?``. The
indexed range pattern already used by sibling list endpoints (``WHERE id < ?``
with ``ORDER BY id DESC LIMIT ?``) makes page depth free; this pins that an
opt-in ``before_id`` cursor takes that path while the legacy offset contract,
the ordering and the per-viewer ownership predicate stay unchanged.

Assertions are scalar SQL/value/call-count checks only -- no timing.
"""

from __future__ import annotations

import asyncio
import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from src.core.auth.managers.device import DeviceMixin
from src.core.security.hardening import HardeningViolation

pytestmark = pytest.mark.unit

_VIEWER = 100
_OTHER = 200

_SCHEMA = """
CREATE TABLE auth_devices (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    fingerprint TEXT,
    name TEXT,
    device_type TEXT,
    trusted INTEGER NOT NULL DEFAULT 0,
    trusted_at INTEGER,
    first_seen_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
);
CREATE INDEX idx_auth_devices_user_id_id ON auth_devices(user_id, id);
"""


class _CountingDB:
    """Real SQLite behind a recorder; records the exact SQL and params used."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.calls: list[tuple[str, tuple]] = []

    def fetch_all(self, sql, params=None):
        self.calls.append((" ".join(sql.split()), tuple(params or ())))
        cur = self.conn.execute(sql, params or ())
        cols = [d[0] for d in cur.description] if cur.description else []
        rows = [dict(zip(cols, r)) for r in cur.fetchall()]
        cur.close()
        return rows


@pytest.fixture
def db():
    conn = sqlite3.connect(":memory:")
    conn.executescript(_SCHEMA)
    rows = [
        (i * 10, _VIEWER, f"fp-{i}", "phone", "ios", 0, None, i, i)
        for i in range(1, 201)
    ]
    rows += [
        (i * 10 + 5, _OTHER, f"fp-{i}", "tablet", "android", 0, None, i, i)
        for i in range(1, 21)
    ]
    conn.executemany(
        "INSERT INTO auth_devices (id, user_id, fingerprint, name, device_type, "
        "trusted, trusted_at, first_seen_at, last_seen_at) VALUES (?,?,?,?,?,?,?,?,?)",
        rows,
    )
    conn.commit()
    return _CountingDB(conn)


class _Mgr(DeviceMixin):
    def __init__(self, db):
        self._db = db


def _ids(devices) -> list[int]:
    return [int(d.id) for d in devices]


def test_keyset_page_is_one_scoped_seek_and_matches_offset(db):
    """A cursor page is one bound, owner-scoped ``id < ?`` seek with parity."""
    mgr = _Mgr(db)
    first = mgr.get_devices(_VIEWER, limit=5, offset=0)
    expected = _ids(mgr.get_devices(_VIEWER, limit=5, offset=5))
    cursor = str(int(first[-1].id))

    db.calls.clear()
    page = mgr.get_devices(_VIEWER, limit=5, before_id=cursor)

    assert len(db.calls) == 1, db.calls
    sql, params = db.calls[0]
    assert "OFFSET" not in sql.upper()
    assert "user_id = ?" in sql
    assert "id < ?" in sql
    assert "ORDER BY id DESC" in sql
    assert "LIMIT ?" in sql
    assert params == (_VIEWER, int(cursor), 5)
    assert _ids(page) == expected
    assert len(page) == 5
    assert all(int(d.user_id) == _VIEWER for d in page)


def test_foreign_cursor_cannot_widen_the_viewers_scope(db):
    """A cursor from another user's rows cannot leak that user's devices."""
    mgr = _Mgr(db)
    foreign = 1995  # belongs to _OTHER, sits between this viewer's ids

    page = mgr.get_devices(_VIEWER, limit=25, before_id=str(foreign))

    assert page
    assert all(int(d.user_id) == _VIEWER for d in page)
    assert all(int(d.id) < foreign for d in page)
    sql, params = db.calls[-1]
    assert "user_id = ?" in sql
    assert "AND id < ?" in sql
    assert params[0] == _VIEWER


@pytest.mark.parametrize(
    "bad", ["abc", "1:2", "-3", "0", "9" * 20, "12345678901234567890", 123, True]
)
def test_invalid_cursors_are_rejected_before_any_read(db, bad):
    """Malformed, out-of-range and non-string cursors never reach SQL."""
    mgr = _Mgr(db)

    with pytest.raises(HardeningViolation):
        mgr.get_devices(_VIEWER, limit=5, before_id=bad)

    assert db.calls == []


def test_mixing_offset_and_cursor_is_rejected(db):
    """Two paging styles cannot be silently combined."""
    mgr = _Mgr(db)

    with pytest.raises(HardeningViolation):
        mgr.get_devices(_VIEWER, limit=5, offset=3, before_id="1990")

    assert db.calls == []


def test_route_forwards_the_cursor_to_the_manager():
    from src.api.routes.auth import devices as routes

    class _Auth:
        def __init__(self):
            self.calls = []

        def get_devices(self, user_id, limit=None, offset=0, before_id=None):
            self.calls.append((user_id, limit, offset, before_id))
            return []

    auth = _Auth()
    with (
        patch.object(routes, "require_user_token"),
        patch.object(routes, "_get_auth", return_value=auth),
    ):
        result = asyncio.run(
            routes.list_devices(
                current_user=SimpleNamespace(user_id=_VIEWER),
                limit=5,
                offset=0,
                before_id="1950",
            )
        )

    assert result == []
    assert auth.calls == [(_VIEWER, 5, 0, "1950")]


def test_route_turns_a_rejected_cursor_into_400():
    from src.api.routes.auth import devices as routes

    with (
        patch.object(routes, "require_user_token"),
        patch.object(
            routes,
            "_get_devices",
            side_effect=HardeningViolation("invalid before_id cursor"),
        ),
    ):
        with pytest.raises(HTTPException) as exc:
            asyncio.run(
                routes.list_devices(
                    current_user=SimpleNamespace(user_id=_VIEWER),
                    limit=5,
                    offset=0,
                    before_id="bad",
                )
            )

    assert exc.value.status_code == 400
