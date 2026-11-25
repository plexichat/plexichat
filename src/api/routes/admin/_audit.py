"""Shared audit sink for mutating admin routes.

Every state-changing admin endpoint should leave a trace in the dual file/DB
admin audit log.  Historically the moderation and security routers recorded
none: their mutations called core helpers that wrote the *state* but never
produced an audit row, so the actor, target and timestamp were unrecoverable.

This helper centralises the existing :func:`log_admin_action` sink so a route
cannot forget it.  The regression suite enumerates the mutating routes and
verifies each one reaches a sink, and verifies this helper really calls the
shared logger rather than being a no-op.
"""

from typing import Any, Dict, Optional

from fastapi import Request


def log_admin_mutation(
    request: Request,
    admin_id: int,
    action: str,
    target_type: str,
    target_id: Optional[int] = None,
    details: Optional[Dict[str, Any]] = None,
) -> bool:
    """Record a successful admin mutation in the shared audit log.

    The actor is ``admin_id``, the target is ``target_type``/``target_id``, the
    caller IP is taken from the request, and the timestamp is added by
    ``AdminLogger`` when it writes the entry.  Imports are local to avoid the
    admin-router import cycle at module-import time (the same pattern the
    roles/approvals routers use).
    """
    from src.core.admin.permissions import log_admin_action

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
    return log_admin_action(
        db,
        admin_id,
        action,
        target_type,
        target_id,
        details,
        ip_address,
    )


__all__ = ["log_admin_mutation"]
