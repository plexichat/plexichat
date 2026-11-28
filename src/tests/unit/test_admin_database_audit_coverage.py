"""Regression: every mutating admin database route must reach an audit sink.

The database router exposes three state-changing migration endpoints
(apply-all, apply-by-version and rollback).  Before this regression they ran
the ``MigrationManager`` through ``run_in_threadpool`` and only recorded a
``logger.error`` on failure, so neither a successful apply nor a rollback left
an admin audit row: the actor, target and timestamp were unrecoverable.

The tests below enumerate the router at collection time (not a hand-maintained
list of route names) and assert each mutating endpoint reaches a named sink,
uses a ``config.db.*`` action and forwards the session-validated actor id.  The
shared helper is exercised too, so a route cannot satisfy the structural check
by calling a no-op.
"""

import asyncio
import inspect
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import HTTPException, Request

from src.api.routes.admin import _audit
from src.api.routes.admin import database as database_routes
from src.api.routes.admin.database import router as database_router

MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
AUDIT_SINKS = (
    "log_admin_mutation(",
    "log_admin_action(",
    "record_privileged_action(",
)

# Endpoint names of the three flagged database mutations.  Used only to prove
# the enumeration is complete and non-vacuous -- coverage is source-based.
EXPECTED_ENDPOINTS = {
    "apply_all_migrations",
    "apply_migration",
    "rollback_migration",
}
EXPECTED_ACTIONS = {
    "apply_all_migrations": "config.db.migrations.apply_all",
    "apply_migration": "config.db.migrations.apply",
    "rollback_migration": "config.db.migrations.rollback",
}


def _mutating_routes(router):
    for route in router.routes:
        methods = set(getattr(route, "methods", ()))
        if not methods & MUTATING_METHODS:
            continue
        endpoint = getattr(route, "endpoint", None)
        if endpoint is None:
            continue
        yield methods, getattr(route, "path", ""), endpoint


def _source(obj) -> str:
    try:
        return inspect.getsource(obj)
    except (OSError, TypeError):  # pragma: no cover - defensive
        return ""


def test_database_mutation_surface_enumeration_is_not_vacuous():
    routes = list(_mutating_routes(database_router))
    names = {getattr(endpoint, "__name__", "?") for _, _, endpoint in routes}
    assert len(routes) == 3, f"expected 3 database mutations, found {len(routes)}"
    assert names == EXPECTED_ENDPOINTS, (
        "database mutation set drifted: "
        f"missing={sorted(EXPECTED_ENDPOINTS - names)} "
        f"unexpected={sorted(names - EXPECTED_ENDPOINTS)}"
    )


def test_every_database_write_route_reaches_an_audit_sink():
    missing = []
    for methods, path, endpoint in _mutating_routes(database_router):
        source = _source(endpoint)
        if not any(sink in source for sink in AUDIT_SINKS):
            missing.append(
                f"{', '.join(sorted(methods))} {path} "
                f"({getattr(endpoint, '__name__', '?')})"
            )
    assert not missing, "database write routes without an audit sink: " + ", ".join(
        sorted(missing)
    )


def test_database_mutations_use_config_db_actions_and_validated_actor():
    """A sink call alone is not enough: bind the action and the actor."""
    for _, _, endpoint in _mutating_routes(database_router):
        name = getattr(endpoint, "__name__", "?")
        source = _source(endpoint)
        assert EXPECTED_ACTIONS[name] in source, (
            f"{name} does not emit its config.db action"
        )
        assert "admin_id = require_admin_permission(" in source, (
            f"{name} does not take the actor from the validated session"
        )
        assert "log_admin_mutation(" in source, (
            f"{name} does not forward the actor to the shared sink"
        )


def test_audit_helper_reaches_the_shared_admin_logger():
    assert "log_admin_action(" in _source(_audit.log_admin_mutation)


def test_database_audit_helper_forwards_actor_target_and_caller_ip(monkeypatch):
    seen = {}

    def fake_log_admin_action(
        db, admin_id, action, target_type, target_id, details, ip
    ):
        seen.update(
            db=db,
            admin_id=admin_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=details,
            ip=ip,
        )
        return True

    import src.api as api
    import src.core.admin.permissions as perm_core

    sentinel_db = object()
    monkeypatch.setattr(api, "get_db", lambda: sentinel_db)
    monkeypatch.setattr(perm_core, "log_admin_action", fake_log_admin_action)

    class _Client:
        host = "198.51.100.7"

    class _Request:
        client = _Client()

    assert _audit.log_admin_mutation(
        _Request(),
        42,
        "config.db.migrations.apply",
        "migration",
        7,
        {"version": "007", "dry_run": False},
    )
    assert seen["db"] is sentinel_db
    assert seen["admin_id"] == 42
    assert seen["action"] == "config.db.migrations.apply"
    assert seen["target_type"] == "migration"
    assert seen["target_id"] == 7
    assert seen["details"] == {"version": "007", "dry_run": False}
    assert seen["ip"] == "198.51.100.7"


# --- Fail-closed regression -------------------------------------------------
# ``log_admin_action`` swallows its own write errors and returns False. A
# route that ignores that result leaves a privileged migration with no audit
# row. These tests pin write-refusal on a falsy audit result for EVERY database
# write route, with a happy-path control so they cannot pass vacuously.


def _gate(monkeypatch, audited):
    monkeypatch.setattr(database_routes, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        database_routes, "require_admin_permission", lambda request, perm: 1
    )
    monkeypatch.setattr(
        database_routes, "require_approved_request", lambda action: None
    )
    monkeypatch.setattr(
        database_routes,
        "require_destructive_confirmation",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(database_routes, "validate_migration_version", lambda v: v)
    monkeypatch.setattr(database_routes.api, "get_db", lambda: object())
    calls = {"audit": [], "work": []}

    def _audit_sink(*args, **kwargs):
        calls["audit"].append((args, kwargs))
        return audited

    monkeypatch.setattr(database_routes, "log_admin_mutation", _audit_sink)

    async def _work(func, *args, **kwargs):
        calls["work"].append((func, args, kwargs))
        return {"ok": True}

    monkeypatch.setattr(database_routes, "run_in_threadpool", _work)
    monkeypatch.setattr(
        database_routes,
        "MigrationManager",
        lambda db: SimpleNamespace(
            apply_all_pending=lambda dry_run: None,
            apply_migration=lambda version, dry_run: None,
            rollback_migration=lambda version: None,
        ),
    )
    return calls


_WRITE_ROUTES = {
    "apply_all_migrations": lambda: database_routes.apply_all_migrations(
        cast(Request, SimpleNamespace()), dry_run=False
    ),
    "apply_migration": lambda: database_routes.apply_migration(
        cast(Request, SimpleNamespace()), "001", dry_run=False
    ),
    "rollback_migration": lambda: database_routes.rollback_migration(
        cast(Request, SimpleNamespace()), "001"
    ),
}
assert set(_WRITE_ROUTES) == EXPECTED_ENDPOINTS, "route inventory drifted"


@pytest.mark.parametrize("name", sorted(_WRITE_ROUTES))
def test_database_mutation_refuses_when_audit_write_fails(monkeypatch, name):
    calls = _gate(monkeypatch, audited=False)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(_WRITE_ROUTES[name]())
    assert exc.value.status_code == 500
    assert "Audit" in str(exc.value.detail)
    assert calls["audit"], "the audit sink must be attempted before refusing"
    assert not calls["work"], "migration must not run when the audit row failed"


@pytest.mark.parametrize("name", sorted(_WRITE_ROUTES))
def test_database_mutation_proceeds_when_audit_write_succeeds(monkeypatch, name):
    calls = _gate(monkeypatch, audited=True)
    assert asyncio.run(_WRITE_ROUTES[name]()) == {"ok": True}
    assert len(calls["audit"]) == 1
    assert len(calls["work"]) == 1
