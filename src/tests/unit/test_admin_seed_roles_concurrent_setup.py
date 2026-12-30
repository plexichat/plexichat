"""Concurrent worker startup must not double-seed the built-in admin roles.

Every worker runs ``admin.setup()`` -> ``ensure_admin_user()`` ->
``_seed_default_admin_roles()`` on boot. The old check-then-INSERT let two
workers both observe an empty ``admin_roles`` table and both insert
``super_admin``; the UNIQUE(name) constraint then aborted one worker's
startup. This test drives two independent in-process seeder instances at the
same database with a barrier forcing both past the existence check.
"""

import sqlite3
import threading

from src.core.admin.auth.auth_mixin import _seed_default_admin_roles

ADMIN_ID = 377919431529074688
NOW = 1_762_600_000

ROLE_DDL = """
CREATE TABLE admin_roles (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    description TEXT,
    permissions TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    created_by INTEGER NOT NULL,
    updated_at INTEGER,
    is_system INTEGER NOT NULL DEFAULT 0,
    position INTEGER NOT NULL DEFAULT 10
);
CREATE TABLE admin_role_assignments (
    admin_id INTEGER NOT NULL,
    role_id INTEGER NOT NULL,
    assigned_at INTEGER NOT NULL,
    assigned_by INTEGER NOT NULL,
    PRIMARY KEY (admin_id, role_id)
);
"""


class Seeder:
    """One in-process worker instance with its own DB connection."""

    type = "sqlite"

    def __init__(self, path, gate):
        # The two connections contend on the same SQLite file while the shared
        # runner is loaded; a 10s busy wait can expire before the first commit
        # is scheduled, failing the race test with "database is locked" rather
        # than exercising the seed logic. Give the lock wait CI-safe headroom.
        self._conn = sqlite3.connect(path, timeout=60)
        self._gate = gate
        self._gated = False

    def fetch_one(self, query, params=()):
        if params == ("super_admin",) and not self._gated:
            self._gated = True
            # Hold both workers at the "role missing" check so neither can
            # insert before the other has checked; no sleeps involved.
            self._gate.wait()
        cur = self._conn.execute(query, tuple(params))
        row = cur.fetchone()
        cols = [d[0] for d in cur.description] if cur.description else []
        cur.close()
        return dict(zip(cols, row)) if row is not None else None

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


def test_concurrent_admin_seed_creates_one_role_and_one_assignment(tmp_path):
    path = str(tmp_path / "admin.sqlite3")
    setup = sqlite3.connect(path)
    setup.executescript(ROLE_DDL)
    setup.close()

    gate = threading.Barrier(2)
    errors = []

    def run_worker():
        worker = Seeder(path, gate)
        try:
            _seed_default_admin_roles(worker, ADMIN_ID, NOW)
        except BaseException as exc:
            errors.append(exc)
        finally:
            worker.close()

    threads = [threading.Thread(target=run_worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == [], f"worker failed during concurrent seed: {errors}"

    verify = sqlite3.connect(path)
    try:
        super_roles = verify.execute(
            "SELECT COUNT(*) FROM admin_roles WHERE name = 'super_admin'"
        ).fetchone()[0]
        support_roles = verify.execute(
            "SELECT COUNT(*) FROM admin_roles WHERE name = 'support_admin'"
        ).fetchone()[0]
        all_roles = verify.execute("SELECT COUNT(*) FROM admin_roles").fetchone()[0]
        assignments = verify.execute(
            "SELECT COUNT(*) FROM admin_role_assignments WHERE admin_id = ?",
            (ADMIN_ID,),
        ).fetchone()[0]
    finally:
        verify.close()

    assert super_roles == 1
    assert support_roles == 1
    assert all_roles == 2
    assert assignments == 1
