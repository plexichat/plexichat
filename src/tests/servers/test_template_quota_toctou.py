"""Regression: the per-user template cap must be atomic with its INSERT.

``TemplateManager.create_template`` used to run a separate
``SELECT COUNT(*) ... WHERE creator_id = ?`` and then issue a bare ``INSERT``.
Two concurrent creators could both read a below-cap count before either row
committed and both insert, pushing a user past ``max_templates_per_user`` --
a quota/capacity TOCTOU bypass.

The cap is now enforced by a single atomic guarded INSERT (plus a PostgreSQL
advisory xact lock keyed by creator). These tests reproduce the losing-racer
interleaving -- an advisory count read that is stale because another create
committed in the gap -- and prove only the authoritative guarded INSERT can
reject the overflow. The source-invariant test ratchets the fix so the guarded
INSERT cannot silently regress to a bare INSERT.

Run with: pytest -n 0 src/tests/servers/test_template_quota_toctou.py
"""

import ast
from pathlib import Path

import pytest

from src.core.servers.exceptions import TemplateError
from src.core.servers.manager.template_ops import TemplateManager

pytestmark = pytest.mark.servers

_SOURCE = (
    Path(__file__).resolve().parents[2] / "core/servers/manager/template_ops.py"
)
_CAP = 2
_LOCK_NAMESPACE = 170


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount

    def close(self):
        pass


class _StaleCountDB:
    """Fake DB whose advisory COUNT is frozen at a deliberately stale value.

    ``execute`` emulates both real backends: a *guarded* INSERT (one carrying
    a ``COUNT(*)`` predicate) inserts only while the REAL row count is below
    the cap; the pre-fix bare INSERT always inserts. The same fake therefore
    accepts the overflow on the old code path and denies it on the fixed one.
    """

    def __init__(self, real_rows, stale_count, db_type="sqlite"):
        self.type = db_type
        self.rows = list(real_rows)
        self.stale_count = int(stale_count)
        self.statements = []
        self.begun = 0
        self.committed = 0
        self.rollbacks = 0

    def fetch_one(self, query, params=()):
        upper = query.upper() if isinstance(query, str) else ""
        if "COUNT(*)" in upper and "SRV_TEMPLATES" in upper:
            return {"count": self.stale_count}
        return None

    def fetch_all(self, query, params=()):
        return []

    def begin_transaction(self):
        self.begun += 1

    def commit(self):
        self.committed += 1

    def rollback(self):
        self.rollbacks += 1

    def execute(self, query, params=(), auto_commit=True):
        self.statements.append((query, params))
        upper = query.strip().upper()
        if "PG_ADVISORY_XACT_LOCK" in upper:
            return _Cursor(1)
        if upper.startswith("INSERT INTO SRV_TEMPLATES"):
            guarded = "COUNT(*)" in upper
            if (not guarded) or len(self.rows) < _CAP:
                self.rows.append(params)
                return _Cursor(1)
            return _Cursor(0)  # cap reached -> the DB inserted nothing
        return _Cursor(1)


class _ServerManager:
    """Only the two calls create_template makes on the server manager."""

    def get_server(self, server_id, user_id):
        return {"id": server_id}

    def require_permission(self, user_id, server_id, permission):
        return None


def _manager(db):
    mgr = TemplateManager(db, _ServerManager())
    mgr._config["max_templates_per_user"] = _CAP
    mgr._generate_id = lambda: 4242
    mgr._generate_template_code = lambda: "code4242"
    mgr.get_template = lambda code, user_id=None: {"code": code}
    return mgr


def _template_inserts(db):
    return [
        q
        for q, _ in db.statements
        if q.strip().upper().startswith("INSERT INTO SRV_TEMPLATES")
    ]


@pytest.mark.servers
def test_cap_enforced_when_advisory_count_is_stale():
    """At the cap with a stale count below it, no template row may be added."""
    db = _StaleCountDB(real_rows=[object()] * _CAP, stale_count=0)
    mgr = _manager(db)

    with pytest.raises(TemplateError, match=r"Maximum templates \(2\) reached"):
        mgr.create_template(7, 99, "overflow")

    assert len(db.rows) == _CAP  # no overflow past the cap
    inserts = _template_inserts(db)
    assert len(inserts) == 1
    # A bare INSERT (the old behaviour) is exactly what this probe catches.
    assert "COUNT(*)" in inserts[0].upper()


@pytest.mark.servers
def test_below_cap_still_creates_template():
    """Positive control: below the cap a template is still created."""
    db = _StaleCountDB(real_rows=[object()] * (_CAP - 1), stale_count=0)
    mgr = _manager(db)

    assert mgr.create_template(7, 99, "ok") is not None
    assert len(db.rows) == _CAP
    assert len(_template_inserts(db)) == 1


@pytest.mark.servers
def test_postgres_serializes_per_creator_before_guarded_insert():
    """PostgreSQL takes a fresh, creator-keyed advisory lock before the write."""
    db = _StaleCountDB(
        real_rows=[object()] * _CAP, stale_count=0, db_type="postgres"
    )
    mgr = _manager(db)

    with pytest.raises(TemplateError, match=r"Maximum templates \(2\) reached"):
        mgr.create_template(7, 99, "overflow")

    locks = [
        (index, query, params)
        for index, (query, params) in enumerate(db.statements)
        if "PG_ADVISORY_XACT_LOCK" in query.upper()
    ]
    assert len(locks) == 1
    lock_index, _lock_sql, lock_params = locks[0]
    insert_index = next(
        index
        for index, (query, _) in enumerate(db.statements)
        if query.strip().upper().startswith("INSERT INTO SRV_TEMPLATES")
    )
    assert lock_index < insert_index
    assert lock_params == (_LOCK_NAMESPACE, 7 & 0x3FFFFFFF)
    # Transaction-scoped: one begin, rolled back on the denied insert.
    assert (db.begun, db.rollbacks) == (1, 1)


@pytest.mark.servers
def test_create_template_keeps_atomic_guarded_insert_source_invariant():
    """Ratchet: create_template must keep the guarded INSERT and PG lock."""
    tree = ast.parse(_SOURCE.read_text(encoding="utf-8"))

    atomic = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name)
            and target.id == "_ATOMIC_TEMPLATE_INSERT_SQL"
            for target in node.targets
        ):
            atomic = node.value
    assert atomic is not None, "atomic guarded INSERT statement missing"

    sql = ast.literal_eval(atomic).upper()
    assert "INSERT INTO SRV_TEMPLATES" in sql
    assert "SELECT" in sql
    assert "WHERE" in sql
    assert "COUNT(" in sql, "quota guard subquery missing from INSERT"

    create_fn = next(
        node
        for cls in tree.body
        if isinstance(cls, ast.ClassDef)
        for node in cls.body
        if isinstance(node, ast.FunctionDef) and node.name == "create_template"
    )
    rendered = ast.dump(create_fn)
    assert "_ATOMIC_TEMPLATE_INSERT_SQL" in rendered, "guarded INSERT not used"
    assert "pg_advisory_xact_lock" in rendered, "Postgres serialization missing"
