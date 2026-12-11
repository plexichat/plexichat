"""The expired-upload sweep is bounded, keyset-ordered and sibling-safe.

Regression for the periodic ``ChunkedUploadManager.cleanup_expired`` sweep.
Before the fixes a due set of N rows issued one unbounded ``SELECT`` (no ORDER
BY / LIMIT) and N single-row ``DELETE`` statements, so a burst of expiries
scaled linearly with N on the write path and could materialise every expired
row in one query. The due set is now bounded with a keyset LIMIT.

Sibling-refresh guard: the sweep used to unlink each temp file BEFORE its
``expires_at``-only guarded batch delete. A sibling worker sharing the same
table can refresh a due session after the snapshot -- chunk progress bumps
``updated_at``, completion flips ``status`` to ``completed``, redemption to
``redeeming`` -- none of which touches ``expires_at``, so the old guard still
matched and the sweep deleted the just-refreshed row and its assembled temp
file. Each delete now restates the snapshot status and ``updated_at``, and
the temp file is unlinked only after this sweep's guarded delete provably
won the row.
"""

import time

import pytest

from src.core.media.chunked import (
    ChunkedUploadManager,
    _SWEEP_BATCH_SIZE,
    create_tables,
)

pytestmark = [pytest.mark.media, pytest.mark.unit]


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class _TableDB:
    """A tiny in-memory stand-in for the sessions table.

    Honours the SELECT's LIMIT (the last parameter) so the drain-over-cycles
    behaviour is observable, and makes the guarded DELETE honour its
    ``expires_at < now AND status = ? AND updated_at = ?`` restatement, so a
    sibling-refreshed row (status/revision changed after the snapshot)
    survives and a second worker's guarded write affects zero rows.
    """

    def __init__(self, n):
        # session id -> (status, updated_at) snapshot pair
        self.table = {f"s-{i}": ("pending", 1000 + i) for i in range(n)}
        self.calls = []

    def fetch_all(self, query, params):
        q = " ".join(query.split())
        self.calls.append(("fetch_all", q, params))
        limit = params[-1] if "LIMIT ?" in q else len(self.table)
        ids = list(self.table)[:limit]
        return [
            {
                "id": i,
                "temp_path": None,
                "status": self.table[i][0],
                "updated_at": self.table[i][1],
            }
            for i in ids
        ]

    def execute(self, query, params):
        q = " ".join(query.split())
        self.calls.append(("execute", q, params))
        if "DELETE FROM media_upload_sessions" in q:
            session_id, _now, status, updated_at = params
            if self.table.get(session_id) == (status, updated_at):
                del self.table[session_id]
                return _Cursor(1)
            return _Cursor(0)
        return _Cursor(1)


def _manager(db):
    mgr = ChunkedUploadManager.__new__(ChunkedUploadManager)
    mgr._db = db
    mgr._confine_temp_path = lambda p: None  # no filesystem work in unit tests
    return mgr


def test_due_set_is_bounded_and_deletes_restate_snapshot():
    db = _TableDB(200)
    mgr = _manager(db)

    assert mgr.cleanup_expired() == 200

    selects = [c for c in db.calls if c[0] == "fetch_all"]
    writes = [c for c in db.calls if c[0] == "execute"]
    assert len(selects) == 1
    assert "ORDER BY expires_at ASC" in selects[0][1]
    assert "LIMIT ?" in selects[0][1]
    assert selects[0][2][-1] == _SWEEP_BATCH_SIZE
    # One guarded DELETE per due row: the snapshot status and updated_at are
    # restated so a sibling refresh between SELECT and DELETE wins the row.
    assert len(writes) == 200
    for _kind, query, params in writes:
        assert "expires_at < ?" in query, "delete must be expiry-guarded"
        assert "status = ?" in query, "delete must restate snapshot status"
        assert "updated_at = ?" in query, "delete must restate snapshot revision"
        assert params[2] == "pending"


def test_expired_backlog_drains_in_bounded_cycles():
    total = _SWEEP_BATCH_SIZE + 150
    db = _TableDB(total)
    mgr = _manager(db)

    first = mgr.cleanup_expired()
    writes_first = [c for c in db.calls if c[0] == "execute"]
    db.calls.clear()
    second = mgr.cleanup_expired()
    writes_second = [c for c in db.calls if c[0] == "execute"]
    third = mgr.cleanup_expired()

    assert first == _SWEEP_BATCH_SIZE
    assert second == 150
    assert third == 0
    assert len(writes_first) == _SWEEP_BATCH_SIZE
    assert len(writes_second) == 150


def test_sweep_processes_every_returned_row():
    # A stub that ignores LIMIT forces many rows through one sweep; every
    # returned row is still processed exactly once.
    class _AllRowsDB(_TableDB):
        def fetch_all(self, query, params):
            self.calls.append(("fetch_all", " ".join(query.split()), params))
            return [
                {
                    "id": i,
                    "temp_path": None,
                    "status": self.table[i][0],
                    "updated_at": self.table[i][1],
                }
                for i in list(self.table)
            ]

    db = _AllRowsDB(2 * _SWEEP_BATCH_SIZE + 17)
    mgr = _manager(db)

    assert mgr.cleanup_expired() == 2 * _SWEEP_BATCH_SIZE + 17
    writes = [c for c in db.calls if c[0] == "execute"]
    assert len(writes) == 2 * _SWEEP_BATCH_SIZE + 17


def test_second_worker_losing_the_delete_race_counts_nothing():
    db = _TableDB(_SWEEP_BATCH_SIZE)
    mgr = _manager(db)

    # Both workers SELECT the same due rows; the guard means only the one
    # that actually deletes them counts / owns the cleanup.
    assert mgr.cleanup_expired() == _SWEEP_BATCH_SIZE
    assert mgr.cleanup_expired() == 0


class _SplicingDB:
    """Delegate to the real db, firing a one-shot sibling write mid-sweep.

    ``hook`` runs (against the real db) immediately before the first DELETE
    statement matching ``predicate`` is delegated.
    """

    def __init__(self, real):
        self._real = real
        self.predicate = None
        self.hook = None

    def __getattr__(self, name):
        return getattr(self._real, name)

    def execute(self, sql, params=()):
        if (
            self.hook is not None
            and self.predicate is not None
            and self.predicate(sql)
        ):
            hook, self.hook = self.hook, None
            hook()
        return self._real.execute(sql, params)


def _insert_expired_session(db, tmp_path, sid, status="pending"):
    now_ms = int(time.time() * 1000)
    rel = f"{sid}.part"
    path = tmp_path / rel
    path.write_bytes(b"assembled-bytes")
    db.execute(
        """INSERT INTO media_upload_sessions
           (id, user_id, filename, content_type, total_size, chunk_size,
            total_chunks, uploaded_chunks, uploaded_bytes, status,
            created_at, updated_at, expires_at, temp_path)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            sid,
            1,
            "file.bin",
            "application/octet-stream",
            10,
            10,
            1,
            0,
            0,
            status,
            now_ms - 2000,
            now_ms - 2000,
            now_ms - 1000,
            rel,
        ),
    )
    return path, now_ms


def test_sibling_redeem_between_snapshot_and_delete_survives(db, tmp_path, monkeypatch):
    # A sibling redeems the completed session (status -> redeeming, fresh
    # updated_at) after our snapshot but before the guarded delete: the row
    # and its assembled temp file must survive untouched.
    create_tables(db)
    path, now_ms = _insert_expired_session(db, tmp_path, "redeem-race", "completed")

    splicing = _SplicingDB(db)
    splicing.predicate = lambda sql: sql.startswith(
        "DELETE FROM media_upload_sessions"
    )

    def sibling_redeems():
        db.execute(
            "UPDATE media_upload_sessions SET status = 'redeeming', "
            "updated_at = ? WHERE id = ?",
            (now_ms + 5000, "redeem-race"),
        )

    splicing.hook = sibling_redeems

    mgr = ChunkedUploadManager(splicing)
    monkeypatch.setattr(mgr, "_temp_dir", str(tmp_path))

    assert mgr.cleanup_expired() == 0
    row = db.fetch_one(
        "SELECT status, updated_at FROM media_upload_sessions WHERE id = ?",
        ("redeem-race",),
    )
    assert row is not None
    assert row["status"] == "redeeming"
    assert row["updated_at"] == now_ms + 5000
    assert path.exists()


def test_sibling_chunk_progress_between_snapshot_and_delete_survives(
    db, tmp_path, monkeypatch
):
    # A sibling records chunk progress (only updated_at moves) after our
    # snapshot: the refreshed session must not be deleted or unlinked.
    create_tables(db)
    path, now_ms = _insert_expired_session(db, tmp_path, "progress-race")

    splicing = _SplicingDB(db)
    splicing.predicate = lambda sql: sql.startswith(
        "DELETE FROM media_upload_sessions"
    )

    def sibling_records_progress():
        db.execute(
            "UPDATE media_upload_sessions SET uploaded_chunks = 1, "
            "updated_at = ? WHERE id = ?",
            (now_ms + 5000, "progress-race"),
        )

    splicing.hook = sibling_records_progress

    mgr = ChunkedUploadManager(splicing)
    monkeypatch.setattr(mgr, "_temp_dir", str(tmp_path))

    assert mgr.cleanup_expired() == 0
    row = db.fetch_one(
        "SELECT status, updated_at FROM media_upload_sessions WHERE id = ?",
        ("progress-race",),
    )
    assert row is not None
    assert row["updated_at"] == now_ms + 5000
    assert path.exists()


def test_cleanup_expired_end_to_end(db, tmp_path, monkeypatch):
    """All due sessions are reaped, their temp files removed; a re-run is a no-op."""
    create_tables(db)
    mgr = ChunkedUploadManager(db)
    monkeypatch.setattr(mgr, "_temp_dir", str(tmp_path))

    now_ms = int(time.time() * 1000)
    ids = []
    paths = []
    for i in range(6):
        sid = f"expiry-{i}"
        rel = f"sweep_{i}.part"
        path = tmp_path / rel
        path.write_bytes(b"x")
        db.execute(
            """INSERT INTO media_upload_sessions
               (id, user_id, filename, content_type, total_size, chunk_size,
                total_chunks, uploaded_chunks, uploaded_bytes, status,
                created_at, updated_at, expires_at, temp_path)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                sid,
                1,
                f"file{i}.bin",
                "application/octet-stream",
                10,
                10,
                1,
                0,
                0,
                "pending",
                now_ms - 2000,
                now_ms - 2000,
                now_ms - 1000,
                rel,
            ),
        )
        ids.append(sid)
        paths.append(path)

    assert mgr.cleanup_expired() == 6
    for sid in ids:
        assert (
            db.fetch_one("SELECT id FROM media_upload_sessions WHERE id = ?", (sid,))
            is None
        )
    for path in paths:
        assert not path.exists()
    assert mgr.cleanup_expired() == 0
