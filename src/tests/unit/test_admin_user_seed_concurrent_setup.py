"""Concurrent worker startup must not double-create the bootstrap admin user.

Every worker runs ``admin.setup()`` -> ``ensure_admin_user()`` on boot. The
old check-then-INSERT let two workers both observe an empty ``admin_users``
table and both insert ``username='admin'``; the UNIQUE(username) constraint
then aborted one worker's startup after it had already generated a different
bootstrap password. This test drives two independent in-process worker
instances at the same SQLite database with a barrier forcing both past the
existence check.
"""

import itertools
import sqlite3
import threading

from src.core.admin.auth import auth_mixin
from src.core.admin.auth.auth_mixin import AuthenticationMixin
from src.utils import encryption

ADMIN_DDL = """
CREATE TABLE admin_users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    email TEXT,
    created_at INTEGER NOT NULL,
    must_setup_otp INTEGER DEFAULT 1
);
"""


class WorkerDatabase:
    """One in-process worker's DB connection with a barrier on the first check."""

    type = "sqlite"

    def __init__(self, path, gate):
        self._conn = sqlite3.connect(path, timeout=10)
        self._gate = gate
        self._gated = False

    def fetch_one(self, query, params=()):
        cur = self._conn.execute(query, tuple(params))
        row = cur.fetchone()
        cols = [d[0] for d in cur.description] if cur.description else []
        cur.close()
        result = dict(zip(cols, row)) if row is not None else None
        if "FROM admin_users WHERE username" in query and not self._gated:
            self._gated = True
            # Hold both workers at the "admin missing" observation so neither
            # can insert before the other has checked; no sleeps involved.
            self._gate.wait()
        return result

    def execute(self, query, params=()):
        cur = self._conn.execute(query, tuple(params))
        self._conn.commit()
        return cur

    def insert_or_ignore(self, table, columns, values):
        cols = ", ".join(columns)
        marks = ", ".join("?" for _ in columns)
        cur = self._conn.execute(
            f"INSERT OR IGNORE INTO {table} ({cols}) VALUES ({marks})",
            tuple(values),
        )
        self._conn.commit()
        return cur.rowcount > 0

    def close(self):
        self._conn.close()


def test_concurrent_admin_bootstrap_creates_one_user(tmp_path, monkeypatch):
    path = str(tmp_path / "admin.sqlite3")
    setup = sqlite3.connect(path)
    setup.executescript(ADMIN_DDL)
    setup.close()

    counter_lock = threading.Lock()
    password_counter = itertools.count(1)
    id_counter = itertools.count(1_000)

    def next_password():
        with counter_lock:
            return f"pw-{next(password_counter)}"

    def next_id():
        with counter_lock:
            return 100_000 + next(id_counter)

    saved = []
    synced = []
    seeded = []

    monkeypatch.setattr(auth_mixin, "_generate_password", next_password)
    monkeypatch.setattr(
        auth_mixin, "_save_admin_credentials", lambda password: saved.append(password)
    )
    monkeypatch.setattr(
        auth_mixin,
        "_sync_password_to_auth_users",
        lambda db, username, password_hash: synced.append((username, password_hash)),
    )
    monkeypatch.setattr(
        auth_mixin,
        "_seed_default_admin_roles",
        lambda db, admin_id, now: seeded.append(admin_id),
    )
    monkeypatch.setattr(encryption, "hash_password", lambda pw: f"hash:{pw}")
    monkeypatch.setattr(encryption, "generate_snowflake_id", next_id)

    gate = threading.Barrier(2)
    errors = []

    def run_worker():
        db = WorkerDatabase(path, gate)
        try:
            worker = AuthenticationMixin.__new__(AuthenticationMixin)
            worker._db = db
            worker.ensure_admin_user()
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)
        finally:
            db.close()

    threads = [threading.Thread(target=run_worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == [], f"worker failed during concurrent bootstrap: {errors}"

    verify = sqlite3.connect(path)
    try:
        admin_rows = verify.execute(
            "SELECT id FROM admin_users WHERE username = 'admin'"
        ).fetchall()
        all_rows = verify.execute("SELECT COUNT(*) FROM admin_users").fetchone()[0]
    finally:
        verify.close()

    assert len(admin_rows) == 1
    assert all_rows == 1
    survivor_id = admin_rows[0][0]
    # Both workers converge on the surviving row for the role seed, and only
    # the worker whose password is actually stored writes the bootstrap
    # credential file / auth_users sync.
    assert seeded == [survivor_id, survivor_id]
    assert len(saved) == 1
    assert len(synced) == 1
