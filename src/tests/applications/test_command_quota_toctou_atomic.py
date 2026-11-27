"""TOCTOU regression for the per-application command cap.

``CommandRegistry.register_command`` ran a separate ``SELECT COUNT(*)`` for
``max_commands_per_app`` and then a separate bare ``INSERT``.  The
UNIQUE(application_id, name, server_id) constraint closes only the duplicate
*NAME* race: two concurrent registrations with different names both read a
below-cap count and both insert, pushing an application past its command cap --
the same bypass class already fixed for applications, emoji, stickers,
soundboard, webhooks, roles, invites and bookmarks.

The cap is now enforced by a single atomic guarded INSERT (plus a PostgreSQL
advisory xact lock).  These tests prove the authoritative guard still rejects
the overflow when the advisory count read is stale (the losing-racer
interleaving) and ratchet the source so the guarded INSERT cannot silently
regress to a bare INSERT.
"""

import ast
from pathlib import Path

import pytest

from src.core.applications.exceptions import CommandLimitError

pytestmark = pytest.mark.unit

_SOURCE = (
    Path(__file__).resolve().parents[2]
    / "core/applications/commands/registry.py"
)
# Only the early advisory COUNT uses this `as count` spelling; the final
# real-count assertion below uses `AS c` so it reads the post-call state.
_ADVISORY_COUNT_SQL = "COUNT(*) as count FROM app_commands"


def _count(db, application_id, server_id=None):
    """Read the real (post-call) command count, bypassing any stale probe."""
    if server_id is None:
        return db.fetch_one(
            "SELECT COUNT(*) AS c FROM app_commands "
            "WHERE application_id = ? AND server_id IS NULL",
            (application_id,),
        )["c"]
    return db.fetch_one(
        "SELECT COUNT(*) AS c FROM app_commands "
        "WHERE application_id = ? AND server_id = ?",
        (application_id, server_id),
    )["c"]


def test_guarded_insert_enforces_global_command_cap_when_advisory_count_is_stale(
    db, app_manager, test_user, monkeypatch
):
    """A stale below-cap count cannot push an app over its command cap.

    The old code's only cap guard was the advisory ``SELECT COUNT(*)``.
    Simulate the losing racer whose read happened before the winning writer
    committed: that count query always returns 0.  With the authoritative
    atomic INSERT guard the overflow row is still refused and the cap holds.
    Reverting the guarded INSERT to a bare INSERT makes this test fail.
    """
    limit = 1
    app_manager._commands._config["max_commands_per_app"] = limit
    app = app_manager.create_application(owner_id=test_user.id, name="Cmd Cap App")
    for i in range(limit):
        app_manager.register_command(app.id, f"seed{i}", f"Seed {i}")
    assert _count(app_manager._db, app.id) == limit

    real_fetch_one = app_manager._db.fetch_one

    def stale_count(sql, params=(), **kwargs):
        if isinstance(sql, str) and _ADVISORY_COUNT_SQL in sql:
            return {"count": 0}
        return real_fetch_one(sql, params)

    monkeypatch.setattr(app_manager._db, "fetch_one", stale_count)

    with pytest.raises(CommandLimitError):
        app_manager.register_command(app.id, "overflow", "Overflow")

    assert _count(app_manager._db, app.id) == limit


def test_guarded_insert_enforces_guild_command_cap_when_advisory_count_is_stale(
    db, app_manager, test_user, test_server, monkeypatch
):
    """Same guard must hold for guild-scoped commands (server_id branch)."""
    server, _owner = test_server
    limit = 1
    app_manager._commands._config["max_commands_per_app"] = limit
    app = app_manager.create_application(owner_id=test_user.id, name="Guild Cap App")
    app_manager.register_command(app.id, "seed", "Seed", server_id=server.id)
    assert _count(app_manager._db, app.id, server.id) == limit

    real_fetch_one = app_manager._db.fetch_one

    def stale_count(sql, params=(), **kwargs):
        if isinstance(sql, str) and _ADVISORY_COUNT_SQL in sql:
            return {"count": 0}
        return real_fetch_one(sql, params)

    monkeypatch.setattr(app_manager._db, "fetch_one", stale_count)

    with pytest.raises(CommandLimitError):
        app_manager.register_command(
            app.id, "overflow", "Overflow", server_id=server.id
        )

    assert _count(app_manager._db, app.id, server.id) == limit


def test_register_command_uses_guarded_insert_source_invariant():
    """Ratchet: register_command must keep the atomic guarded INSERT.

    A plain ``INSERT ... VALUES`` after a separate COUNT check reopens the
    TOCTOU.  Require both guarded ``INSERT ... SELECT ... WHERE (SELECT COUNT)``
    statements and the PostgreSQL advisory-lock serialization.
    """
    tree = ast.parse(_SOURCE.read_text(encoding="utf-8"))

    atomic = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if (
                isinstance(target, ast.Name)
                and target.id.startswith("_ATOMIC_")
                and "COMMAND_INSERT" in target.id
            ):
                atomic[target.id] = ast.literal_eval(node.value)

    assert set(atomic) == {
        "_ATOMIC_GLOBAL_COMMAND_INSERT_SQL",
        "_ATOMIC_GUILD_COMMAND_INSERT_SQL",
    }, "guarded INSERT statements missing"
    for name, sql in atomic.items():
        upper = sql.upper()
        assert "INSERT INTO APP_COMMANDS" in upper, name
        assert "SELECT" in upper and "WHERE" in upper, name
        assert "COUNT(" in upper, f"{name}: quota guard subquery missing"

    fn = next(
        n
        for cls in tree.body
        if isinstance(cls, ast.ClassDef)
        for n in cls.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        and n.name == "register_command"
    )
    rendered = ast.dump(fn)
    assert "pg_advisory_xact_lock" in rendered, "Postgres serialization missing"
    assert "_ATOMIC_GLOBAL_COMMAND_INSERT_SQL" in rendered
    assert "_ATOMIC_GUILD_COMMAND_INSERT_SQL" in rendered
