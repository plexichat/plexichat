from typing import List
from fastapi import APIRouter, HTTPException, Depends

import src.api as api
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.routes.users.helpers import require_user_token
from src.api.schemas.servers import (
    RoleResponse,
    RoleCreateRequest,
    RoleUpdateRequest,
)
from src.api.schemas.common import SnowflakeID, ErrorResponse, SuccessResponse
from src.core.database import cached, invalidate_pattern
from src.core.security.hardening import parse_id
from src.core.telemetry.scrubbing import redact_secrets

import utils.logger as logger
from src.core.events.gateway_emit import (
    emit_guild_role_create,
    emit_guild_role_update,
    emit_guild_role_delete,
)

router = APIRouter()

# Cache prefix shared by the roles listing and its invalidation on mutations.
_ROLES_CACHE_PREFIX = "server_roles_api"


async def _require_roles_manage(
    server_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> None:
    """Live, per-request ``roles.manage`` gate for the cached roles listing.

    ``get_server_roles`` memoises its response for up to the cache TTL. The
    cached lookup cannot also be where authorization is enforced: on a cache
    hit the endpoint body never runs, so a caller whose ``roles.manage`` grant
    was revoked -- or who was removed from the server by a path that does not
    invalidate this API cache (e.g. an admin-side permission edit) -- would
    keep reading the privileged role set from a still-warm entry.

    FastAPI resolves dependencies *before* entering the endpoint (and thus
    before the ``@cached`` wrapper reads the cache), so enforcing the check
    here keeps authorization on every request while the expensive fetch stays
    cached. Error mapping mirrors ``get_server_roles`` so the endpoint's HTTP
    contract is unchanged.

    A bot token carries its owner's ``user_id`` (the bot account id lives in
    ``account_id``). The ``require_permission`` below would therefore check the
    *owner's* server roles -- a server owner holds every server permission, so
    a narrow-scope bot credential could manage roles as its owner. Reject bot
    credentials before any identity-based lookup.
    """
    require_user_token(current_user)
    servers_mod = api.get_servers()
    if not servers_mod:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Servers module not available"}},
        )
    try:
        sid = parse_id(server_id, "server ID")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid server ID"}},
        )
    try:
        servers_mod.require_permission(current_user.user_id, sid, "roles.manage")
    except HTTPException:
        raise
    except Exception as e:
        exc_name = type(e).__name__
        if "NotFound" in exc_name:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Server not found"}},
            )
        if "Access" in exc_name or "Permission" in exc_name:
            raise HTTPException(
                status_code=403,
                detail={"error": {"code": 403, "message": "Access denied"}},
            )
        raise


def _require_role_in_server(
    servers_mod, role_id: int, server_id: int, user_id: int
) -> None:
    """Fail closed unless ``role_id`` actually belongs to ``server_id``.

    The role-mutation routes authorize ``roles.manage`` against the server in
    the URL, but the core ``update_role``/``delete_role`` primitives take only
    a role id and re-authorize against the *role's* server.  A manager of two
    servers could therefore present server A in the path while mutating a role
    owned by server B: the mutation itself is authorized in B, but the route
    then labels the result with A's id and broadcasts ``GUILD_ROLE_UPDATE`` /
    ``GUILD_ROLE_DELETE`` for A with B's role object -- leaking B's role name,
    colour and permission bitmask to every member of A and poisoning A's
    client-side role cache with a role that does not exist there.

    Bind the id to the path server before any mutation, treating a foreign
    role exactly like a missing one (404), the same URL-server binding the
    emoji detail/update/delete routes enforce.
    """
    try:
        role = servers_mod.get_role(role_id, user_id)
        role_server_id = int(role.server_id) if role is not None else None
    except (TypeError, ValueError):
        role_server_id = None
    if role_server_id != server_id:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Role not found"}},
        )


def _invalidate_roles_listing_cache() -> None:
    """Drop cached role listings and permission-derived channel visibility.

    Creating, updating or deleting a role -- and assigning/removing a role from
    a member, which reuses this helper -- changes the effective ``channels.view``
    permission of everyone holding that role. The manager invalidates its
    ``perms:`` snapshots on a role change, but the permission-filtered channel
    lists cached at the manager tier (``server_channels``) and at this API tier
    (``server_channels_api``) are keyed by the viewer and are *not* covered by
    that invalidation. Without the two extra clears below, a member whose
    channel access was just revoked keeps reading those channels from cache
    until the 30s TTL expires -- an authorization bypass via stale cache.
    """
    invalidate_pattern(f"{_ROLES_CACHE_PREFIX}:*")
    invalidate_pattern("server_channels_api:*")
    invalidate_pattern("server_channels:*")


def role_to_dict(role, server_id: int) -> dict:
    """Serialize a server role object into a gateway-safe dict.

    Snowflake ids are decimal strings: a JSON number past 2**53 would be
    rounded by JS clients.
    """
    role_id = getattr(role, "id", None)
    return {
        "id": None if role_id is None else str(role_id),
        "server_id": str(server_id),
        "name": getattr(role, "name", None),
        "color": getattr(role, "color", None),
        "position": getattr(role, "position", 0),
        "permissions": getattr(role, "permissions", {}) or {},
        "hoist": getattr(role, "hoist", False),
        "mentionable": getattr(role, "mentionable", False),
        "is_default": getattr(role, "is_default", False),
    }


@router.get(
    "/{server_id}/roles",
    response_model=List[RoleResponse],
    summary="List server roles",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid server ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Server not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
@cached(ttl=300, prefix=_ROLES_CACHE_PREFIX)
async def get_server_roles(
    server_id: str,
    current_user: TokenInfo = Depends(get_current_user),
    _roles_manage_gate: None = Depends(_require_roles_manage),
) -> List[RoleResponse]:
    # Defense in depth: the live gate above already rejects bot credentials on
    # every request (including cache hits). Keep the guard here too so the
    # identity boundary holds if this handler is called without the dependency.
    require_user_token(current_user)
    servers_mod = api.get_servers()
    if not servers_mod:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Servers module not available"}},
        )

    try:
        sid = parse_id(server_id, "server ID")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid server ID"}},
        )

    try:
        roles = servers_mod.get_roles(current_user.user_id, sid)
        server_id_value = SnowflakeID(sid)
        return [
            RoleResponse(
                id=SnowflakeID(r.id),
                server_id=server_id_value,
                # Read-time scrub: the stored role name is administrator- or
                # role-manager-supplied free text. Write-time UIText guards only
                # new rows, so a legacy row carrying a pasted credential would
                # otherwise be echoed verbatim by this member-facing role list.
                name=redact_secrets(r.name),
                color=getattr(r, "color", None),
                position=getattr(r, "position", 0),
                permissions=getattr(r, "permissions", {}),
                hoist=getattr(r, "hoist", False),
                mentionable=getattr(r, "mentionable", False),
                is_default=getattr(r, "is_default", False),
            )
            for r in (roles or [])
        ]
    except Exception as e:
        exc_name = type(e).__name__
        if "NotFound" in exc_name:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Server not found"}},
            )
        elif "Access" in exc_name or "Permission" in exc_name:
            raise HTTPException(
                status_code=403,
                detail={"error": {"code": 403, "message": "Access denied"}},
            )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/{server_id}/roles",
    response_model=RoleResponse,
    summary="Create role",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid server ID or data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Server not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def create_role(
    server_id: str,
    body: RoleCreateRequest,
    current_user: TokenInfo = Depends(get_current_user),
) -> RoleResponse:
    require_user_token(current_user)
    servers_mod = api.get_servers()
    if not servers_mod:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Servers module not available"}},
        )

    try:
        try:
            sid = parse_id(server_id, "server ID")
        except (ValueError, TypeError):
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid server ID"}},
            )

        servers_mod.require_permission(current_user.user_id, sid, "roles.manage")
        role = servers_mod.create_role(
            user_id=current_user.user_id,
            server_id=sid,
            name=body.name,
            color=body.color,
            permissions=body.permissions,
            hoist=body.hoist,
            mentionable=body.mentionable,
        )
        emit_guild_role_create(sid, role_to_dict(role, sid))
        _invalidate_roles_listing_cache()
        return RoleResponse(
            id=SnowflakeID(role.id),
            server_id=SnowflakeID(sid),
            name=role.name,
            color=getattr(role, "color", None),
            position=getattr(role, "position", 0),
            permissions=getattr(role, "permissions", {}),
            hoist=getattr(role, "hoist", False),
            mentionable=getattr(role, "mentionable", False),
        )
    except HTTPException:
        raise
    except Exception as e:
        exc_name = type(e).__name__
        if "NotFound" in exc_name:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Server not found"}},
            )
        # Must precede the generic "Permission" match: "InvalidPermissionKeyError"
        # contains "Permission", so the 400 branch was otherwise unreachable and
        # an unknown permission key surfaced as a misleading 403.
        elif "InvalidPermissionKey" in exc_name:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid request"}},
            )
        elif "Permission" in exc_name or "Hierarchy" in exc_name:
            raise HTTPException(
                status_code=403,
                detail={"error": {"code": 403, "message": "Access denied"}},
            )
        elif "Limit" in exc_name:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Role limit reached"}},
            )

        logger.error(f"Failed to create role in server {server_id}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.patch(
    "/{server_id}/roles/{role_id}",
    response_model=RoleResponse,
    summary="Update role",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid ID or data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Role not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def update_role(
    server_id: str,
    role_id: str,
    body: RoleUpdateRequest,
    current_user: TokenInfo = Depends(get_current_user),
) -> RoleResponse:
    require_user_token(current_user)
    servers_mod = api.get_servers()
    if not servers_mod:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Servers module not available"}},
        )

    try:
        try:
            sid = parse_id(server_id, "server ID")
            rid = parse_id(role_id, "role ID")
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid ID"}},
            )

        servers_mod.require_permission(current_user.user_id, sid, "roles.manage")
        _require_role_in_server(servers_mod, rid, sid, current_user.user_id)
        update_data = body.model_dump(exclude_unset=True)
        role = servers_mod.update_role(current_user.user_id, rid, **update_data)
        emit_guild_role_update(sid, role_to_dict(role, sid))
        _invalidate_roles_listing_cache()
        return RoleResponse(
            id=SnowflakeID(role.id),
            server_id=SnowflakeID(sid),
            name=role.name,
            color=getattr(role, "color", None),
            position=getattr(role, "position", 0),
            permissions=getattr(role, "permissions", {}),
            hoist=getattr(role, "hoist", False),
            mentionable=getattr(role, "mentionable", False),
            is_default=getattr(role, "is_default", False),
        )
    except HTTPException:
        raise
    except Exception as e:
        exc_name = type(e).__name__
        if "NotFound" in exc_name:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Role not found"}},
            )
        # Must precede the generic "Permission" match: "InvalidPermissionKeyError"
        # contains "Permission", so the 400 branch was otherwise unreachable and
        # an unknown permission key surfaced as a misleading 403. Mirrors the
        # ordering already used by create_role above.
        elif "InvalidPermissionKey" in exc_name:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid request"}},
            )
        elif (
            "Permission" in exc_name or "Hierarchy" in exc_name or "Default" in exc_name
        ):
            raise HTTPException(
                status_code=403,
                detail={"error": {"code": 403, "message": "Access denied"}},
            )

        logger.error(
            f"Failed to update role {role_id} in server {server_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.delete(
    "/{server_id}/roles/{role_id}",
    response_model=SuccessResponse,
    summary="Delete role",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Role not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def delete_role(
    server_id: str, role_id: str, current_user: TokenInfo = Depends(get_current_user)
) -> SuccessResponse:
    require_user_token(current_user)
    servers_mod = api.get_servers()
    if not servers_mod:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Servers module not available"}},
        )

    try:
        try:
            sid = parse_id(server_id, "server ID")
            rid = parse_id(role_id, "role ID")
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid ID"}},
            )

        servers_mod.require_permission(current_user.user_id, sid, "roles.manage")
        _require_role_in_server(servers_mod, rid, sid, current_user.user_id)
        servers_mod.delete_role(current_user.user_id, rid)
        emit_guild_role_delete(sid, rid)
        _invalidate_roles_listing_cache()
        return SuccessResponse(success=True, message=None)
    except HTTPException:
        raise
    except Exception as e:
        exc_name = type(e).__name__
        if "NotFound" in exc_name:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Role not found"}},
            )
        elif (
            "Permission" in exc_name or "Hierarchy" in exc_name or "Default" in exc_name
        ):
            raise HTTPException(
                status_code=403,
                detail={"error": {"code": 403, "message": "Access denied"}},
            )

        logger.error(
            f"Failed to delete role {role_id} in server {server_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
