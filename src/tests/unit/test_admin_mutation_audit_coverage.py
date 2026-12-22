"""Census of the aggregated admin router: every mutation is audited.

Every state-changing admin route must either reach an audit sink in its own
source, or be listed below with the reason it needs no route-level row (the
mutation is audited in the core service, or the endpoint is a read-only
validator / authentication bootstrap / derived-state maintenance operation).

The route set is enumerated from the router at collection time, not from a
hand-maintained list, so a newly added mutating admin route fails this test
until it is audited or explicitly classified.  Classifications are checked for
staleness in both directions: once a route gains a sink its entry must be
removed, and an entry for a no-longer-existing route fails.
"""

import inspect

from src.api.routes.admin import router as admin_router

MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# Call shapes that prove the handler itself (or a named helper it calls) writes
# an admin/privileged audit row.
AUDIT_SINKS = (
    "log_admin_mutation(",
    "log_admin_action(",
    "record_privileged_action(",
    "_audit_license_action(",
)

# Routes without a route-level sink, keyed "module:endpoint", each with the
# reason no route-level audit row is required.  Keep the reason concrete.
CLASSIFIED = {
    # Authentication bootstrap/teardown: no persistent admin-managed state.
    "src.api.routes.admin.auth:admin_logout": (
        "auth teardown: revokes the caller's own session token; the admin "
        "identity is not even resolved"
    ),
    "src.api.routes.admin.auth:admin_begin_otp_setup": (
        "self-service OTP setup start: mints a pending challenge/secret but "
        "enables nothing until the audited verify-otp step succeeds"
    ),
    # Audited inside the core service with an atomic audit-first write.
    "src.api.routes.admin.auth:admin_force_password_change": (
        "core force_password_change writes the admin audit row under the "
        "same transaction (see core/admin/auth/password_mixin.py)"
    ),
    # Read-only despite the POST verb.
    "src.api.routes.admin.licensing:validate_license_key": (
        "read-only validation of a proposed license payload; applies nothing"
    ),
    "src.api.routes.admin.plexijoin:test_connection": (
        "read-only connectivity probe to an existing connection"
    ),
    # Derived-state maintenance: the search index is rebuilt from the
    # authoritative database rows and changes no account/privilege/config
    # state. These routes are already gated by maintenance scope, a
    # single-use approval and an explicit destructive-confirmation phrase.
    "src.api.routes.admin.reindex:reindex_search": (
        "rebuilds the derived search index; authoritative state unchanged"
    ),
    "src.api.routes.admin.reindex:reindex_standalone": (
        "rebuilds the derived search index in the background; authoritative "
        "state unchanged"
    ),
    "src.api.routes.admin.reindex:reindex_cancel": (
        "sets the in-memory cancel flag of a running reindex; no persistent "
        "state change"
    ),
    "src.api.routes.admin.reindex:reindex_conversation": (
        "rebuilds one conversation's derived search-index entries; "
        "authoritative state unchanged"
    ),
    # Core sinks own the tamper-evident row.
    "src.api.routes.admin.artifacts:admin_delete_artifact": (
        "core ArtifactManager.delete writes artifact.delete through "
        "log_admin_action (see core/artifacts/manager.py)"
    ),
    "src.api.routes.admin.artifacts:admin_purge_expired": (
        "core retention purge writes the HMAC-chained audit row with the "
        "acting admin (see core/artifacts/retention.py)"
    ),
}


def _mutating_routes(router):
    """Yield (methods, path, endpoint) for every concrete mutating route."""

    def walk(current):
        for route in current.routes:
            included = getattr(route, "original_router", None)
            if included is not None:
                yield from walk(included)
                continue
            methods = set(getattr(route, "methods", ()) or ())
            endpoint = getattr(route, "endpoint", None)
            if endpoint is None or not methods & MUTATING_METHODS:
                continue
            yield methods & MUTATING_METHODS, getattr(route, "path", ""), endpoint

    return list(walk(router))


def _key(endpoint) -> str:
    return f"{endpoint.__module__}:{endpoint.__name__}"


def _source(endpoint) -> str:
    try:
        return inspect.getsource(endpoint)
    except (OSError, TypeError):  # pragma: no cover - defensive
        return ""


def test_census_is_complete_and_classifications_are_fresh():
    routes = _mutating_routes(admin_router)
    # Non-vacuity: the walk must find the real mutation surface, not an empty
    # list because the included-router shape changed.
    assert len(routes) >= 50, f"enumerated only {len(routes)} mutating routes"

    missing = []
    classified_seen = set()
    for methods, path, endpoint in routes:
        key = _key(endpoint)
        has_sink = any(sink in _source(endpoint) for sink in AUDIT_SINKS)
        if has_sink:
            assert key not in CLASSIFIED, (
                f"{key} now reaches an audit sink; remove its stale classification"
            )
            continue
        reason = CLASSIFIED.get(key)
        if reason is None:
            missing.append(f"{', '.join(sorted(methods))} {path} ({key})")
            continue
        assert reason.strip(), f"empty classification reason for {key}"
        classified_seen.add(key)

    assert not missing, (
        "mutating admin routes without an audit sink or classification: "
        + ", ".join(sorted(missing))
    )
    stale = set(CLASSIFIED) - classified_seen
    assert not stale, (
        f"classifications for routes that no longer exist: {sorted(stale)}"
    )
