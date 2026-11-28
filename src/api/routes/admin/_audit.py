"""Shared audit sink for mutating admin routes.

Every state-changing admin endpoint should leave a trace in the dual file/DB
admin audit log.  Historically the moderation and security routers recorded
none: their mutations called core helpers that wrote the *state* but never
produced an audit row, so the actor, target and timestamp were unrecoverable.

This helper centralises the existing :func:`log_admin_action` sink so a route
cannot forget it.  The regression suite enumerates the mutating routes and
verifies each one reaches a sink, and verifies this helper really calls the
shared logger rather than being a no-op.

The actor written to the row is bound to the identity the server authenticated
for the request, never to a value a caller supplies to this shared helper.
"""

from typing import Any, Dict, Optional

from fastapi import Request

# Bound once at import time. ``log_admin_mutation`` used to execute
# ``from src.core.admin.permissions import log_admin_action`` in its body,
# so every audit write paid an identical module import dispatch for a
# request-invariant binding. Binding the module here removes that repeated
# per-call lookup; the attribute is still resolved at call time
# (``_permissions.log_admin_action(...)``), so patchability and the
# serialized audit output stay unchanged.
from src.core.admin import permissions as _permissions


def _server_authoritative_actor(request: Request, admin_id: int) -> int:
    """Resolve the actor the server authenticated for ``request``.

    A shared audit sink cannot trust the caller for the actor id: a forged
    ``admin_id`` would attribute a privileged mutation to a different admin.
    ``get_admin_from_token`` / ``require_admin_permission`` cache the verified
    admin id on the request, bound to the credential that produced it; reuse
    that cache so a bare or planted ``_pcs_verified_admin_id`` is never trusted.
    Routes that authenticate a normal user dependency instead fall back to the
    authenticated ``request.state.user``.  Only requests with neither (unit-test
    doubles and internal calls) keep the caller's value.
    """
    state = getattr(request, "state", None)
    if state is None:
        return admin_id

    # Admin session routes: credential-bound verified admin id.
    try:
        from src.api.routes.admin.utils import (
            _cached_admin_id,
            _credential_binding,
        )

        verified = _cached_admin_id(request, _credential_binding(request))
        if verified is not None:
            return verified
    except Exception:  # pragma: no cover - non-request test doubles
        pass

    # Token-authenticated routes may carry no admin-session cache.
    user = getattr(state, "user", None)
    if user is None:
        try:
            user = request.scope.get("state", {}).get("user")
        except Exception:  # pragma: no cover - non-request test doubles
            user = None
    user_id = getattr(user, "user_id", None) if user is not None else None
    if user_id is not None and not isinstance(user_id, bool):
        try:
            user_id = int(user_id)
        except (TypeError, ValueError):
            user_id = None
        if user_id is not None and user_id > 0:
            return user_id

    return admin_id


def log_admin_mutation(
    request: Request,
    admin_id: int,
    action: str,
    target_type: str,
    target_id: Optional[int] = None,
    details: Optional[Dict[str, Any]] = None,
) -> bool:
    """Record a successful admin mutation in the shared audit log.

    The actor is bound to the identity the server authenticated for this
    request (see :func:`_server_authoritative_actor`) rather than trusted from
    the caller, so a forged ``admin_id`` cannot attribute a mutation to another
    admin.  The target is ``target_type``/``target_id``, the caller IP is taken
    from the request, and the timestamp is added by ``AdminLogger`` when it
    writes the entry.  The permissions binding is hoisted to module scope so
    audit writes do not repeat the identical import dispatch; the call still
    resolves the symbol at call time, so patching remains possible.
    """
    # The caller-supplied value is only a fallback for request doubles.
    actor_id = _server_authoritative_actor(request, admin_id)

    db = None
    try:
        import src.api as api

        db = api.get_db()
    except Exception:  # pragma: no cover - defensive, file logging still works
        db = None

    # A request without a resolved client (unit tests, internal calls)
    # must not break the audit write itself.
    client = getattr(request, "client", None)
    ip_address = getattr(client, "host", None) or "unknown"
    return _permissions.log_admin_action(
        db,
        actor_id,
        action,
        target_type,
        target_id,
        details,
        ip_address,
    )


__all__ = ["log_admin_mutation"]
