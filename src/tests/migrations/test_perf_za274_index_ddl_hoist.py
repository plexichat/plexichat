"""Scalar regression: migration 011 derives its static index DDL only once.

The index name, table name and column names are fixed literals in ``INDEXES``.
Before the hoist, every ``up()``/``down()`` call re-validated them and rebuilt
the identical SQL strings. The statements now live in module-level constants,
so repeated calls must reuse them without touching the identifier guard.
"""

import importlib.util
from pathlib import Path
from unittest import mock

import src.core.migrations.migrations as pkg


def _load_migration():
    path = Path(pkg.__file__).parent / "011_admin_audit_action_created_index.py"
    spec = importlib.util.spec_from_file_location("migration_011_perf_za274", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _RecordingDb:
    def __init__(self):
        self.statements = []

    def execute(self, sql, params=None):
        self.statements.append(sql)


def test_index_ddl_is_derived_once_and_reused():
    migration = _load_migration()
    name, table, columns = migration.INDEXES[0]
    expected_create = (
        f"CREATE INDEX IF NOT EXISTS {name} ON {table} ({', '.join(columns)})"
    )
    expected_drop = f"DROP INDEX IF EXISTS {name}"

    # Same bytes as the pre-hoist f-strings produced.
    assert migration.CREATE_STATEMENTS == (expected_create,)
    assert migration.DROP_STATEMENTS == (expected_drop,)

    db = _RecordingDb()
    with mock.patch.object(
        migration,
        "require_identifier",
        side_effect=AssertionError("identifier re-derived per call"),
    ):
        migration.up(db)
        migration.down(db)
        migration.up(db)

    assert db.statements == [expected_create, expected_drop, expected_create]
