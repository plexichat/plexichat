"""
Admin PlexiJoin federation routes for managing inter-instance connections.
"""

import json

from fastapi import APIRouter, Request, HTTPException, Query
from typing import Annotated, Any, Dict, Optional

from .utils import (
    check_host_restriction,
    require_admin_permission,
)
from ._audit import log_admin_mutation
from src.api.request_guards import read_body_capped
from src.api.schemas.common import ErrorResponse, SnowflakeIDParam
from src.core.plexijoin.validation import validate_shared_key
from src.core.security.hardening import HardeningViolation
from src.core.telemetry.scrubbing import redact_secrets
import utils.logger as logger

router = APIRouter()

# Free-text columns served by the admin connection / inbound-request readers.
# Write-time scrubbing only protects rows written after it landed; a historical
# row can still carry a pasted credential. Redact these fields on read so a
# secret never reaches an authorized admin response.
_PLEXIJOIN_READ_TEXT_FIELDS = ("remote_url", "requested_by", "note")

# ``manager.test_connection`` returns ``str(e)`` under ``error`` for a
# blocked SSRF target or any outbound exception. That text can embed the
# remote URL, a resolved internal address, a proxy/DSN fragment or a
# filesystem path (CWE-209). Keep the detail in the server log; return a
# stable, non-sensitive value to the admin client. This is a 200 response
# body, so the error middleware's 5xx sanitizer does not apply here.
_CLIENT_CONNECTION_TEST_ERROR = "Connection test failed"


def _safe_connection_test_error(error: object) -> str | None:
    """Return a client-safe connection-test error, never raw exception text."""
    return _CLIENT_CONNECTION_TEST_ERROR if error else None


def _audit_connect_denial(request: Request) -> None:
    """Record a refused federation connect in the forced DB audit sink.

    A caller without ``admin.plexijoin.manage`` used to receive a uniform 403
    with no operator-trail row, while every successful create writes a
    ``plexijoin.create`` row. Emit one failed row with a single fixed reason:
    never the submitted shared key, remote URL, note or raw client IP, and a
    failed audit write must never turn the refusal into a 500.
    """
    try:
        from src.core.admin.permissions import log_admin_action
        from .utils import get_admin_from_token
        import src.api as api

        try:
            db = api.get_db()
        except Exception:
            db = None
        try:
            admin_id = get_admin_from_token(request)
        except Exception:
            admin_id = None
        log_admin_action(
            db,
            # Ungated denials still get an audit row; 0 marks "no resolvable
            # admin" without dropping the record.
            admin_id or 0,
            "plexijoin.create",
            "connection",
            None,
            {"reason": "plexijoin_connect_denied"},
            status="failed",
        )
    except Exception:
        logger.warning("Failed to record PlexiJoin connect denial audit", exc_info=True)


#: The client-facing ``/Join/request`` route caps its body at 64 KiB (see
#: ``src.api.routes.join.MAX_JOIN_BODY``). ``Request.json()`` buffers the whole
#: payload before returning, so without an endpoint-level cap a caller holding
#: an admin token could make an admin worker allocate an arbitrary amount of
#: memory with one POST -- no proxy size limit is guaranteed on every path.
#: PlexiJoin envelopes carry little more than a URL and a note, so the same
#: 64 KiB ceiling is generous here too.
MAX_ADMIN_JOIN_BODY = 64 * 1024


async def _read_admin_join_json(request: Request) -> Dict[str, Any]:
    """Read and decode a bounded JSON object for a mutating admin route.

    ``read_body_capped`` consumes ``request.stream()`` incrementally and fails
    as soon as the running byte count crosses the ceiling, so a chunked body
    (or a lying ``Content-Length``) cannot force the allocation. It caches the
    bytes on the request exactly as ``Request.body()`` does, which also keeps
    this route's 400 contract for malformed input.
    """
    try:
        raw = await read_body_capped(request, MAX_ADMIN_JOIN_BODY)
        body = json.loads(raw.decode("utf-8"))
    except HTTPException:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request body"}},
        ) from exc
    if not isinstance(body, dict):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request body"}},
        )
    return body


def _serialize_connection(conn) -> dict:
    """Admin-contract shape: snowflakes as decimal strings, rowids numeric.

    ``id`` is the connection's ``INTEGER PRIMARY KEY`` rowid, so it stays a
    JSON number (a rowid can never reach JS's 2**53 rounding threshold).
    ``created_by`` is the creating admin's 64-bit snowflake, which must be a
    decimal string or a JS ``Number`` would round it.
    """
    data = {
        # Rowid: stays numeric (see docstring).
        "id": conn["id"],
        "remote_instance_id": conn["remote_instance_id"],
        "remote_url": conn["remote_url"],
        "status": conn["status"],
        "connected_at": conn.get("connected_at"),
        "messages_in": conn.get("messages_in", 0),
        "messages_out": conn.get("messages_out", 0),
        "last_activity": conn.get("last_activity"),
        "note": conn.get("note"),
        "created_at": conn["created_at"],
        # created_by is the creating admin's snowflake.
        "created_by": str(conn["created_by"])
        if conn.get("created_by") is not None
        else None,
    }
    for field in _PLEXIJOIN_READ_TEXT_FIELDS:
        if field in data:
            data[field] = redact_secrets(data[field])
    return data


def _serialize_inbound_request(req) -> dict:
    """Admin-contract shape for inbound requests.

    As in :func:`_serialize_connection`, ``id`` is an ``INTEGER PRIMARY KEY``
    rowid and stays numeric; ``reviewed_by`` is an admin snowflake and becomes
    a decimal string.
    """
    data = {
        # Rowid: stays numeric (see docstring).
        "id": req["id"],
        "remote_instance_id": req["remote_instance_id"],
        "remote_url": req["remote_url"],
        "requested_by": req.get("requested_by"),
        "note": req.get("note"),
        "status": req["status"],
        "requested_at": req["requested_at"],
        "reviewed_at": req.get("reviewed_at"),
        # reviewed_by is the reviewing admin's snowflake (or None).
        "reviewed_by": str(req["reviewed_by"])
        if req.get("reviewed_by") is not None
        else None,
    }
    for field in _PLEXIJOIN_READ_TEXT_FIELDS:
        if field in data:
            data[field] = redact_secrets(data[field])
    return data


class _EncryptionService:
    """Adapter exposing ``utils.encryption`` to the PlexiJoin manager.

    The crypto module is imported lazily inside each method so importing this
    route module never requires the encryption stack to be present. The adapter
    is defined once at import time instead of being re-created on every
    federation admin request.
    """

    @staticmethod
    def encrypt(data: str) -> str:
        import utils.encryption as enc_mod

        return enc_mod.encrypt_data(data)

    @staticmethod
    def decrypt(data: str) -> str:
        import utils.encryption as enc_mod

        return enc_mod.decrypt_data(data)


_ENCRYPTION_SERVICE = None


def _encryption_service():
    """Return the shared encryption adapter, or ``None`` when crypto is absent."""
    global _ENCRYPTION_SERVICE
    if _ENCRYPTION_SERVICE is None:
        try:
            import utils.encryption  # noqa: F401
        except Exception:
            return None
        _ENCRYPTION_SERVICE = _EncryptionService()
    return _ENCRYPTION_SERVICE


def _get_plexijoin_manager(request, *, require_encryption: bool = True):
    """Get PlexiJoin manager instance.

    Read-only endpoints pass ``require_encryption=False``: they never emit a
    shared key, so requiring (and, on a cold worker, importing) the crypto
    stack just to list metadata is both a latency tax and an unnecessary
    availability dependency. No secret is exposed by skipping it.
    """
    import src.api as api_mod
    from src.core.plexijoin import PlexiJoinManager
    from src.core.admin.logging import get_admin_logger
    import utils.licensing as license_module

    db = api_mod.get_db()
    if db is None:
        raise HTTPException(
            status_code=503,
            detail={"error": {"code": 503, "message": "Database not available"}},
        )
    admin_logger = get_admin_logger()

    if not license_module.has_feature("plexijoin", default=False):
        raise HTTPException(
            status_code=403,
            detail={
                "error": {
                    "code": 403,
                    "message": "PlexiJoin feature is not licensed",
                }
            },
        )

    encryption_service = _encryption_service() if require_encryption else None

    if require_encryption and encryption_service is None:
        raise HTTPException(
            status_code=503,
            detail={
                "error": {
                    "code": 503,
                    "message": "PlexiJoin encryption service is not available",
                }
            },
        )

    return PlexiJoinManager(
        db=db,
        admin_logger=admin_logger,
        encryption_service=encryption_service,
    )


# === Outbound Connections ===


@router.get(
    "/plexijoin/connections",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid query parameters"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Service unavailable"},
    },
)
async def list_connections(
    request: Request,
    status: Annotated[
        Optional[str], Query(max_length=32, description="Filter by connection status")
    ] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    per_page: Annotated[int, Query(ge=1, le=200)] = 50,
    before: Annotated[
        Optional[str],
        Query(
            max_length=64,
            description='Keyset cursor "<created_at>:<id>" of the last row seen',
        ),
    ] = None,
):
    """List all outbound federation connections.

    ``before`` is optional and additive: the cursor continues from a row the
    caller already has, replacing the OFFSET walk while leaving the paged
    contract (and the response shape) exactly as it was.
    """
    check_host_restriction(request)
    # Scope gate (also closes the IDOR-style read of federation metadata by
    # authenticated admins who lack the federation scope).
    require_admin_permission(request, "admin.plexijoin.manage")

    try:
        # Admin reads never emit shared keys: skip the AEAD work and the
        # crypto-service dependency on this hot path.
        manager = _get_plexijoin_manager(request, require_encryption=False)
        result = manager.list_connections(
            status=status,
            page=page,
            per_page=per_page,
            decrypt_keys=False,
            before=before,
        )

        connections_data = []
        for conn in result["connections"]:
            connections_data.append(_serialize_connection(conn))

        return {
            "connections": connections_data,
            "total": result["total"],
            "page": result["page"],
            "per_page": result["per_page"],
            "pages": result["pages"],
        }
    except HTTPException:
        raise
    except HardeningViolation as e:
        # The manager validates the cursor before touching the DB; a bad one is
        # caller input, not an internal failure. The client-visible text stays
        # static: ``str(e)`` echoes the caller's raw cursor (and whatever the
        # validator embedded in it) back in the response body (CWE-209), so the
        # detail is logged server-side only.
        logger.info("PlexiJoin list connections rejected cursor: %s", e)
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid pagination cursor"}},
        ) from e
    except Exception as e:
        logger.error(f"PlexiJoin list connections error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/plexijoin/connections/{connection_id}",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Connection not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Service unavailable"},
    },
)
async def get_connection(request: Request, connection_id: SnowflakeIDParam):
    """Get a specific connection by ID."""
    check_host_restriction(request)
    # Scope gate before touching the row: this id is caller-controlled, so an
    # authenticated-but-unscoped admin must not be able to read arbitrary
    # connections by id.
    require_admin_permission(request, "admin.plexijoin.manage")

    try:
        manager = _get_plexijoin_manager(request, require_encryption=False)
        connection = manager.get_connection(connection_id, decrypt_keys=False)

        if not connection:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Connection not found"}},
            )

        return _serialize_connection(connection)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"PlexiJoin get connection error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/plexijoin/connections",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Service unavailable"},
    },
)
async def create_connection(request: Request):
    """Create a new outbound federation connection."""
    check_host_restriction(request)
    try:
        _admin = require_admin_permission(request, "admin.plexijoin.manage")
    except HTTPException as exc:
        if exc.status_code in (401, 403):
            # The 403 used to be invisible while every successful create
            # leaves a forced ``plexijoin.create`` row. Emit one failed row
            # with a fixed reason so the refusal stays in the operator trail.
            _audit_connect_denial(request)
        raise

    try:
        body = await _read_admin_join_json(request)

        remote_instance_id = body.get("remote_instance_id")
        remote_url = body.get("remote_url")
        shared_key = body.get("shared_key")
        note = body.get("note")

        if not remote_instance_id or not remote_url or not shared_key:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "code": 400,
                        "message": "remote_instance_id, remote_url, and shared_key are required",
                    }
                },
            )

        # The operator-supplied shared key is the HMAC signing key for every
        # federation envelope on this connection. The manager's validator only
        # shape-checks imported keys (``require_strong=False``) to preserve
        # legacy deployments, so enforce the generated-key strength floor here
        # at the one caller-supplied entry point. HardeningViolation subclasses
        # ValueError and is turned into a clean 400 by the handler below.
        shared_key = validate_shared_key(shared_key, require_strong=True)

        manager = _get_plexijoin_manager(request)

        connection = manager.create_connection(
            remote_instance_id=remote_instance_id,
            remote_url=remote_url,
            shared_key=shared_key,
            note=note,
            admin_id=_admin,
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )

        # Minting a connection stores an HMAC shared signing key (a
        # credential) and persists cross-instance trust state. The manager's
        # injected AdminLogger call is a best-effort audit; force a queryable
        # DB row and drop stale admin authorization snapshots via the shared
        # privileged sink.
        log_admin_mutation(
            request,
            _admin,
            "plexijoin.create",
            "connection",
            connection["id"],
            {"remote_instance_id": remote_instance_id},
        )

        # ``connection_id`` is the row's INTEGER PRIMARY KEY rowid and stays
        # numeric, matching _serialize_connection.
        return {"success": True, "connection_id": connection["id"]}
    except HTTPException:
        raise
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request"}},
        )
    except Exception as e:
        logger.error(f"PlexiJoin create connection error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.delete(
    "/plexijoin/connections/{connection_id}",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Connection not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Service unavailable"},
    },
)
async def delete_connection(request: Request, connection_id: SnowflakeIDParam):
    """Disconnect and delete an outbound connection."""
    check_host_restriction(request)
    _admin = require_admin_permission(request, "admin.plexijoin.manage")

    try:
        manager = _get_plexijoin_manager(request)

        success = manager.delete_connection(
            connection_id=connection_id,
            admin_id=_admin,
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )

        if not success:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Connection not found"}},
            )

        # Severing a federation link mutates persisted cross-instance state;
        # route the audit through the shared privileged sink.
        log_admin_mutation(
            request,
            _admin,
            "plexijoin.delete",
            "connection",
            connection_id,
            None,
        )

        return {"success": True}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"PlexiJoin delete connection error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/plexijoin/connections/{connection_id}/test",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Connection not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Service unavailable"},
    },
)
async def test_connection(request: Request, connection_id: SnowflakeIDParam):
    """Test connectivity to a remote instance."""
    check_host_restriction(request)
    _admin = require_admin_permission(request, "admin.plexijoin.manage")

    try:
        manager = _get_plexijoin_manager(request)
        result = await manager.test_connection(connection_id)

        if isinstance(result, dict) and "error" in result:
            result = dict(result)
            result["error"] = _safe_connection_test_error(result["error"])
        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"PlexiJoin test connection error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


# === Inbound Requests ===


@router.get(
    "/plexijoin/requests",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Service unavailable"},
    },
)
async def list_requests(
    request: Request,
    status: Optional[str] = Query(
        None, max_length=32, description="Filter by request status"
    ),
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    before: Annotated[
        Optional[str],
        Query(
            max_length=64,
            description='Keyset cursor "<requested_at>:<id>" of the last row seen',
        ),
    ] = None,
):
    """List inbound federation requests.

    ``before`` is optional and additive: the cursor continues from a row the
    caller already has, replacing the OFFSET walk while leaving the paged
    contract (and the response shape) exactly as it was.
    """
    check_host_restriction(request)
    # Scope gate: inbound requests carry remote URLs, notes and requesting-peer
    # identities. Authentication alone must not expose them to an admin who
    # lacks the federation permission (IDOR-style read).
    require_admin_permission(request, "admin.plexijoin.manage")

    try:
        manager = _get_plexijoin_manager(request)
        kwargs: Dict[str, Any] = {"status": status, "page": page, "per_page": per_page}
        if before is not None:
            kwargs["before"] = before
        result = manager.list_requests(**kwargs)

        requests_data = []
        for req in result["requests"]:
            requests_data.append(_serialize_inbound_request(req))

        return {
            "requests": requests_data,
            "total": result["total"],
            "page": result["page"],
            "per_page": result["per_page"],
            "pages": result["pages"],
        }
    except HTTPException:
        raise
    except HardeningViolation as e:
        # The manager validates the cursor before touching the DB; a bad one is
        # caller input, not an internal failure. Keep the detail server-side:
        # ``str(e)`` would echo the raw cursor back in the response body.
        logger.info("PlexiJoin list requests rejected cursor: %s", e)
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid pagination cursor"}},
        ) from e
    except Exception as e:
        logger.error(f"PlexiJoin list requests error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/plexijoin/requests/{request_id}/approve",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Request not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Service unavailable"},
    },
)
async def approve_request(request: Request, request_id: SnowflakeIDParam):
    """Approve an inbound federation request."""
    check_host_restriction(request)
    _admin = require_admin_permission(request, "admin.plexijoin.manage")

    try:
        manager = _get_plexijoin_manager(request)

        result = manager.approve_request(
            request_id=request_id,
            admin_id=_admin,
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )

        # Approving an inbound federation request grants cross-instance trust.
        # PlexiJoinManager's injected AdminLogger call is best-effort; force a
        # queryable DB row and drop stale admin authorization snapshots.
        log_admin_mutation(
            request,
            _admin,
            "plexijoin.approve_request",
            "inbound_request",
            result["id"],
            {"remote_instance_id": result["remote_instance_id"]},
        )

        return {"success": True, "request": _serialize_inbound_request(result)}
    except HTTPException:
        raise
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request"}},
        )
    except Exception as e:
        logger.error(f"PlexiJoin approve request error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/plexijoin/requests/{request_id}/deny",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Request not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Service unavailable"},
    },
)
async def deny_request(request: Request, request_id: SnowflakeIDParam):
    """Deny an inbound federation request."""
    check_host_restriction(request)
    _admin = require_admin_permission(request, "admin.plexijoin.manage")

    try:
        manager = _get_plexijoin_manager(request)

        result = manager.deny_request(
            request_id=request_id,
            admin_id=_admin,
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )

        # Denying an inbound federation request is an approval decision that
        # withholds cross-instance access; force a queryable privileged row.
        log_admin_mutation(
            request,
            _admin,
            "plexijoin.deny_request",
            "inbound_request",
            result["id"],
            {"remote_instance_id": result["remote_instance_id"]},
        )

        return {"success": True, "request": _serialize_inbound_request(result)}
    except HTTPException:
        raise
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request"}},
        )
    except Exception as e:
        logger.error(f"PlexiJoin deny request error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


# === Status & Analytics ===


@router.get(
    "/plexijoin/status",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Service unavailable"},
    },
)
async def get_status(request: Request):
    """Get federation health summary."""
    check_host_restriction(request)
    require_admin_permission(request, "admin.plexijoin.manage")

    try:
        manager = _get_plexijoin_manager(request)
        status = manager.get_status_summary()

        return status
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"PlexiJoin status error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/plexijoin/traffic",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid query parameters"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Service unavailable"},
    },
)
async def get_traffic(
    request: Request,
    hours: int = Query(24, ge=1, le=168),
):
    """Get traffic data for the specified hours."""
    check_host_restriction(request)
    require_admin_permission(request, "admin.plexijoin.manage")

    try:
        manager = _get_plexijoin_manager(request)
        traffic = manager.get_traffic_data(hours=hours)

        return {"hours": hours, "data": traffic}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"PlexiJoin traffic error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
