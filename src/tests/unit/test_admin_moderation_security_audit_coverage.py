"""Regression: every mutating moderation/security admin route must be audited.

The moderation and security routers perform 26 state-changing operations
(report reviews, hash/user bans, automod rules/config, IP blocks, access-token
lifecycle, banned usernames and session revocation).  Before this regression
they wrote the state through ``src.core`` helpers but never reached an admin
audit sink, so the actor, target and timestamp were unrecoverable.

The tests below enumerate the routers at collection time (not a hand-maintained
list of route names) and assert each mutating endpoint reaches a sink.  They
also exercise the shared helper itself so a route cannot satisfy the structural
check by calling a no-op.
"""

import inspect

from src.api.routes.admin import _audit
from src.api.routes.admin.moderation import router as moderation_router
from src.api.routes.admin.security import router as security_router

MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
AUDIT_SINKS = (
    "log_admin_mutation(",
    "log_admin_action(",
    "record_privileged_action(",
)

# Endpoint names of the 26 flagged mutations.  Used only to prove the
# enumeration is complete and non-vacuous -- coverage itself is source-based.
EXPECTED_ENDPOINTS = {
    "review_hash_report",
    "review_message_report",
    "review_user_report",
    "block_hash_manually",
    "unblock_hash",
    "block_user",
    "unblock_user",
    "create_automod_rule",
    "update_automod_rule",
    "delete_automod_rule",
    "update_automod_config",
    "block_ip",
    "create_access_token",
    "update_access_token",
    "rotate_access_token",
    "add_access_token_scope",
    "remove_access_token_scope",
    "revoke_access_token",
    "unrevoke_access_token",
    "unblock_ip",
    "add_banned_username",
    "remove_banned_username",
    "force_logout",
    "admin_lock_user",
    "admin_unlock_user",
    "logout_all_users",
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


def test_flagged_mutation_surface_enumeration_is_not_vacuous():
    routes = list(_mutating_routes(moderation_router))
    routes += list(_mutating_routes(security_router))
    names = {getattr(endpoint, "__name__", "?") for _, _, endpoint in routes}
    assert len(routes) == 26, f"expected 26 flagged mutations, found {len(routes)}"
    assert names == EXPECTED_ENDPOINTS, (
        "flagged mutation set drifted: "
        f"missing={sorted(EXPECTED_ENDPOINTS - names)} "
        f"unexpected={sorted(names - EXPECTED_ENDPOINTS)}"
    )


def test_every_flagged_mutating_route_reaches_an_audit_sink():
    missing = []
    for router in (moderation_router, security_router):
        for methods, path, endpoint in _mutating_routes(router):
            source = _source(endpoint)
            if not any(sink in source for sink in AUDIT_SINKS):
                missing.append(
                    f"{', '.join(sorted(methods))} {path} "
                    f"({getattr(endpoint, '__name__', '?')})"
                )
    assert not missing, "mutating admin routes without an audit sink: " + ", ".join(
        sorted(missing)
    )


def test_audit_helper_reaches_the_shared_admin_logger():
    assert "log_admin_action(" in _source(_audit.log_admin_mutation)


def test_audit_helper_forwards_actor_target_and_caller_ip(monkeypatch):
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
        "security.ip.block",
        "ip_address",
        None,
        {"ip_address": "203.0.113.4"},
    )
    assert seen["db"] is sentinel_db
    assert seen["admin_id"] == 42
    assert seen["action"] == "security.ip.block"
    assert seen["target_type"] == "ip_address"
    assert seen["target_id"] is None
    assert seen["details"] == {"ip_address": "203.0.113.4"}
    assert seen["ip"] == "198.51.100.7"
