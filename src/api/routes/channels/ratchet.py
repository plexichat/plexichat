"""
API route: GET /api/channels/{channel_id}/ratchet

Returns the active ratchet interval for a channel, including the
wrapped start key, so that an authenticated client can decrypt
historical channel content offline.

The endpoint is a read-only state query and always returns ``200``
with the current ratchet state for the channel. The ``enabled`` field
in the response reflects whether the server is licensed for the
premium ``channel_ratchet_encryption`` feature; on an unlicensed
server the field is ``false`` and ``interval`` is ``None``. The
encryption write path (``send``/``edit``) is what the licence gates,
not this read.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query

import src.api as api
import utils.logger as logger
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.schemas.common import ErrorResponse
from src.core.events.snowflakes import stringify_snowflake_ids
from src.utils.encryption.channel_ratchet import ChannelRatchetManager
from src.utils.encryption.channel_ratchet.gate import ratchet_encryption_licensed

from .helpers import (
    RATCHET_SORT_FIELDS,
    require_channel_snowflake,
    require_order,
    require_pagination,
    require_sort,
)


def _resolve_manager(db: Any) -> Optional[ChannelRatchetManager]:
    try:
        if db is None:
            return None
        try:
            is_connected = bool(getattr(db, "is_connected", lambda: False)())
        except Exception:
            is_connected = False
        if not is_connected:
            return None
        if not db.table_exists("channel_ratchet_intervals"):
            return None
        return ChannelRatchetManager(db)
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug(f"Failed to build ChannelRatchetManager: {type(exc).__name__}")
        return None


def _stringify_ids(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy with snowflake fields serialized as decimal strings.

    Delegates to the shared gateway serializer so the ratchet payload cannot
    drift from every other event: a JavaScript ``Number`` cannot represent a
    64-bit snowflake exactly, so serving id fields as JSON numbers makes the
    client derive mismatched ratchet keys.
    """
    return stringify_snowflake_ids(payload)


def _parse_channel_id(channel_id: str) -> int:
    # The ratchet endpoints used a bare int(), so negative and oversized ids
    # reached the lookup layer and key derivation. Delegate to the channel
    # boundary helper, which uses the shared snowflake range guard.
    return require_channel_snowflake(channel_id)


def _channel_server_id(channel: Any) -> Any:
    """Return the parent server id carried by a channel returned by the servers module."""
    if isinstance(channel, dict):
        return channel.get("server_id")
    return getattr(channel, "server_id", None)


def _conversation_channel(servers_mod: Any, cid: int) -> Any:
    """Reverse-map a conversation-addressed ratchet id to its backing channel.

    Clients also address the ratchet endpoint by the linked conversation id
    (the ratchet alias). Deleting a server does not tombstone its channels, so
    the membership-agnostic reverse lookup still resolves and lets the caller
    check both the parent server's liveness and the viewer's live
    ``channels.view`` grant on the real channel. A genuine DM has no server
    channel and returns ``None``.
    """
    by_conversation = getattr(servers_mod, "get_channel_by_conversation", None)
    if not callable(by_conversation):
        return None
    return by_conversation(cid)


def _channel_field(mapping: Any, field: str) -> Any:
    """Read ``field`` from a channel projection (mapping or model object)."""
    if isinstance(mapping, dict):
        return mapping.get(field)
    return getattr(mapping, field, None)


def _server_is_tombstoned(servers_mod: Any, server_id: Any) -> bool:
    """True when the parent server is gone (``srv_servers.deleted = 1``).

    Deleting a server only flips its ``deleted`` flag: the channel row and its
    linked messaging conversation stay live, and the membership/permission
    caches behind ``get_channel`` (or the participant row behind
    ``get_conversation``) can keep granting after the server is tombstoned.
    ``server_exists`` is the membership-agnostic helper that filters
    ``deleted = 0``; consult it before serving a wrapped ratchet key. A
    channel/conversation with no parent server (a DM) has no id to test and is
    left to the existing live-authority decision.
    """
    if server_id is None:
        return False
    exists_probe = getattr(servers_mod, "server_exists", None)
    if not callable(exists_probe):
        return False
    return not bool(exists_probe(server_id))


def _require_channel_access(cid: int, user_id: int, token_type: str = "user") -> None:
    """Raise ``HTTPException`` unless ``user_id`` can still see the channel.

    Fail-closed live-authority gate for both ratchet key reads. ``get_channel``
    re-checks server membership and ``channels.view`` on every call, but a
    viewer who loses that grant usually remains a *participant* in the linked
    conversation (participation is seeded on join and is not a view grant).
    Treating a denied channel read as "maybe this is a DM" and falling through
    to ``get_conversation`` would hand the wrapped interval key -- and with it
    the ability to decrypt past messages -- to a revoked viewer on the strength
    of that stale participation verdict. Probe ``channel_exists`` so a genuine
    channel denial is final, and never let a warm membership/role cache stand
    in for the live decision.
    """
    messaging = api.get_messaging()
    servers_mod = api.get_servers()
    if messaging is None and servers_mod is None:
        raise HTTPException(
            status_code=500,
            detail={
                "error": {
                    "code": 500,
                    "message": "Messaging / servers module not available",
                }
            },
        )

    try:
        if servers_mod is not None and hasattr(servers_mod, "get_channel"):
            channel = servers_mod.get_channel(cid, user_id)
            if channel is not None:
                # A live channel view is not enough: the parent server may have
                # been deleted while the channel row and its caches stayed
                # live. Fail closed when the server is tombstoned.
                if _server_is_tombstoned(servers_mod, _channel_server_id(channel)):
                    raise HTTPException(
                        status_code=404,
                        detail={"error": {"code": 404, "message": "Channel not found"}},
                    )
                return
            # The channel row exists but the live membership/view probe denied.
            # That verdict is authoritative: do not fall through to the
            # participation-based DM path, where a stale participant row can
            # still grant access after the role was revoked.
            exists_probe = getattr(servers_mod, "channel_exists", None)
            if callable(exists_probe) and exists_probe(cid):
                raise HTTPException(
                    status_code=403,
                    detail={"error": {"code": 403, "message": "Channel access denied"}},
                )

        if messaging is not None and hasattr(messaging, "get_conversation"):
            conv = messaging.get_conversation(cid, user_id)
            if conv is not None:
                # Conversation-addressed ratchet reads resolve a server channel
                # through its linked conversation id. Participation there is
                # seeded for every member of the parent server
                # (ParticipantService.is_participant) independent of
                # ``channels.view``, so the DM-shaped participation verdict is
                # NOT the channel view grant the direct channel-id path above
                # enforces. Reverse-map the alias and re-run the same live view
                # decision before serving the wrapped interval key; a genuine
                # DM has no backing channel and stays participation-gated.
                backing = (
                    _conversation_channel(servers_mod, cid)
                    if servers_mod is not None
                    else None
                )
                backing_channel_id = _channel_field(backing, "id")
                if backing_channel_id is not None:
                    # Deleting a server only flips ``srv_servers.deleted``:
                    # the channel and its conversation stay live, so deny a
                    # tombstoned parent before any key read (as the direct
                    # channel path does).
                    if _server_is_tombstoned(
                        servers_mod, _channel_field(backing, "server_id")
                    ):
                        raise HTTPException(
                            status_code=404,
                            detail={
                                "error": {"code": 404, "message": "Channel not found"}
                            },
                        )
                    get_channel = getattr(servers_mod, "get_channel", None)
                    if not callable(get_channel):
                        # A backing channel exists but view cannot be proven.
                        raise HTTPException(
                            status_code=403,
                            detail={
                                "error": {
                                    "code": 403,
                                    "message": "Channel access denied",
                                }
                            },
                        )
                    try:
                        backing_channel_id = int(backing_channel_id)
                    except (TypeError, ValueError):
                        raise HTTPException(
                            status_code=404,
                            detail={
                                "error": {"code": 404, "message": "Channel not found"}
                            },
                        )
                    if get_channel(backing_channel_id, user_id) is None:
                        exists_probe = getattr(servers_mod, "channel_exists", None)
                        exists = True
                        if callable(exists_probe):
                            try:
                                exists = bool(exists_probe(backing_channel_id))
                            except Exception:
                                exists = True  # unproven: fail closed as 403
                        raise HTTPException(
                            status_code=403 if exists else 404,
                            detail={
                                "error": {
                                    "code": 403 if exists else 404,
                                    "message": (
                                        "Channel access denied"
                                        if exists
                                        else "Channel not found"
                                    ),
                                }
                            },
                        )
                # A genuine DM/group conversation (no backing server
                # channel). A bot token's ``user_id`` is its human owner, so
                # participation here would hand the bot the owner's wrapped
                # interval keys -- and with them the ability to decrypt the
                # owner's private messages. Bot credentials must not read
                # private-conversation key material.
                if token_type != "user":
                    raise HTTPException(
                        status_code=403,
                        detail={
                            "error": {
                                "code": 403,
                                "message": (
                                    "A user token is required for direct messages"
                                ),
                            }
                        },
                    )
                return

        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Channel not found"}},
        )
    except HTTPException:
        raise
    except Exception as exc:
        # A failing live probe must never be read as a grant.
        logger.debug(f"channel access probe failed: {type(exc).__name__}")
        raise HTTPException(
            status_code=500,
            detail={
                "error": {
                    "code": 500,
                    "message": "Failed to verify channel access",
                }
            },
        ) from exc


def _resolve_db() -> Any:
    try:
        return api.get_db() if hasattr(api, "get_db") else None
    except Exception:
        return None


async def get_channel_ratchet(
    channel_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> Dict[str, Any]:
    """Return the active ratchet interval for a channel.

    The response is a JSON-safe dict with the interval id, the
    start/end message ids, the base64-wrapped ``start_key``, and
    the context tag used for HKDF info construction. When the
    server is not licensed for ``channel_ratchet_encryption`` the
    response is still ``200`` with ``enabled: false`` and
    ``interval: None`` so clients can detect the feature flag
    without a separate config call.
    """
    cid = _parse_channel_id(channel_id)
    _require_channel_access(cid, current_user.user_id, current_user.token_type)

    db = _resolve_db()
    enabled = ratchet_encryption_licensed()
    manager = _resolve_manager(db)
    snapshot = manager.snapshot(cid) if manager is not None else None
    if snapshot is None:
        return {
            "channel_id": str(cid),
            "interval": None,
            "enabled": enabled,
        }
    return {
        "channel_id": str(cid),
        "interval": _stringify_ids(snapshot),
        "enabled": enabled,
    }


async def get_channel_ratchet_intervals(
    channel_id: str,
    limit: Optional[int] = Query(None, ge=1, le=200),
    offset: Optional[int] = Query(None, ge=0, le=100_000),
    sort: Optional[str] = Query(None, max_length=32),
    order: Optional[str] = Query(None, max_length=16),
    current_user: TokenInfo = Depends(get_current_user),
) -> Dict[str, Any]:
    """Return every ratchet interval for a channel, newest first.

    The client ratchet calls this when an envelope names an interval that
    is no longer active (a rotation it did not observe), so it can still
    resolve historical ciphertext. Each entry carries the same fields as
    the active-interval endpoint's ``interval``.
    """
    safe_limit, safe_offset = require_pagination(limit, offset)
    safe_sort = require_sort(sort, RATCHET_SORT_FIELDS)
    safe_order = require_order(order)
    cid = _parse_channel_id(channel_id)
    _require_channel_access(cid, current_user.user_id, current_user.token_type)

    db = _resolve_db()
    enabled = ratchet_encryption_licensed()
    manager = _resolve_manager(db)
    intervals = manager.snapshot_list(cid) if manager is not None else []
    # stringify_snowflake_ids only converts id fields with str(), so ordering
    # the raw snapshots by str(field) is identical to ordering the serialized
    # ones. Sort first, then serialize only the requested page: a small page
    # no longer rebuilds every fetched snapshot's dicts.
    if safe_sort:
        intervals.sort(
            key=lambda item: str(item.get(safe_sort, "")),
            reverse=(safe_order == "desc"),
        )
    page = intervals[safe_offset : safe_offset + safe_limit]
    return {
        "channel_id": str(cid),
        "intervals": [_stringify_ids(item) for item in page],
        "enabled": enabled,
    }


def register_ratchet_routes(router: APIRouter) -> None:
    """Attach the ratchet endpoints to an existing channels router."""
    router.add_api_route(
        "/{channel_id}/ratchet",
        get_channel_ratchet,
        methods=["GET"],
        summary="Get active ratchet interval for a channel",
        responses={
            400: {"model": ErrorResponse, "description": "Invalid channel ID"},
            401: {"model": ErrorResponse, "description": "Not authenticated"},
            403: {"model": ErrorResponse, "description": "Access denied"},
            404: {
                "model": ErrorResponse,
                "description": "Channel ratchet not enabled or not found",
            },
            500: {"model": ErrorResponse, "description": "Internal server error"},
        },
    )
    router.add_api_route(
        "/{channel_id}/ratchet/intervals",
        get_channel_ratchet_intervals,
        methods=["GET"],
        summary="List ratchet intervals for a channel",
        responses={
            400: {"model": ErrorResponse, "description": "Invalid channel ID"},
            401: {"model": ErrorResponse, "description": "Not authenticated"},
            403: {"model": ErrorResponse, "description": "Access denied"},
            404: {
                "model": ErrorResponse,
                "description": "Channel not found",
            },
            500: {"model": ErrorResponse, "description": "Internal server error"},
        },
    )
