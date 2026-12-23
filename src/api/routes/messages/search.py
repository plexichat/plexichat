"""
Message search routes - Search messages in channels.
"""

from src.core.security.hardening import parse_id
from src.core.messaging.render_generation import get as get_render_generation

import asyncio

from typing import List
from fastapi import APIRouter, HTTPException, Depends, Query
from starlette.concurrency import run_in_threadpool

import src.api as api
import utils.logger as logger
from src.core.database import cached
from src.core.database.cache.request_local import (
    channel_by_conversation_key,
    coalesced_cache_get,
)
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.routes.users.helpers import authenticated_cache_key
from src.api.schemas.messages import MessageResponse
from src.api.schemas.common import ErrorResponse
from .helpers import (
    _message_to_response,
    batch_attachment_file_ids,
    batch_embed_suppressed_ids,
    batch_poll_results,
    require_bot_server_channel_scope,
)

router = APIRouter(tags=["Messages"])


def _not_found() -> HTTPException:
    return HTTPException(
        status_code=404,
        detail={"error": {"code": 404, "message": "Channel not found"}},
    )


def _search_channel_key(channel_id, user_id) -> str:
    """Full-identity memo key for a viewer's channel resolution."""
    return f"search_messages:channel:{int(channel_id)}:{int(user_id)}"


def _search_exists_key(channel_id) -> str:
    """Membership-agnostic memo key for a channel existence probe."""
    return f"search_messages:exists:{int(channel_id)}"


def _search_get_channel(servers_mod, channel_id, user_id):
    """Resolve ``get_channel`` once per request for the search live gate.

    The gate is a route-level check that runs before the cached body; the
    cached body's authoritative core gate resolves the same conversation-id
    alias. Both share this request-local memo, so the alias fallback branch
    no longer pays for a duplicate lookup. ``None`` (denial or DM) is
    memoised; exceptions are not, and the live decision is unchanged.
    """
    getter = getattr(servers_mod, "get_channel", None)
    if not callable(getter):
        return None
    return coalesced_cache_get(
        _search_channel_key(channel_id, user_id),
        loader=lambda: getter(channel_id, user_id),
    )


def _search_channel_exists(servers_mod, channel_id):
    """Resolve the membership-agnostic existence probe once per request."""
    probe = getattr(servers_mod, "channel_exists", None)
    if not callable(probe):
        return None
    return coalesced_cache_get(
        _search_exists_key(channel_id),
        loader=lambda: bool(probe(channel_id)),
    )


def _search_reverse(servers_mod, channel_id):
    """Resolve the conversation-id alias once per request.

    Uses the same key as the cached body's authoritative core gate so the
    fallback branch's lookup is reused instead of repeated.
    """
    reverse = getattr(servers_mod, "get_channel_by_conversation", None)
    if not callable(reverse):
        return None
    return coalesced_cache_get(
        channel_by_conversation_key(channel_id),
        loader=lambda: reverse(channel_id),
    )


# Partition search-result cache entries by credential: generate_cache_key()
# reduces TokenInfo to TokenInfo:<user_id>, which a bot shares with its owner.
# Without this, a bot's search hits can be served to the owner (or vice versa).
#
# Only the *data* work lives behind this decorator. The authorization gate stays
# in the route handler and runs on EVERY request, including cache hits: the
# decorator returns before this function is entered on a warm entry, so a viewer
# whose channel/conversation access was revoked must never reach a still-warm
# result body. This mirrors the gate-before-cache layout used by the presence
# and reaction read paths.
@cached(
    ttl=60,
    prefix="search_messages_api",
    key_builder=authenticated_cache_key("search_messages_api"),
)
async def _search_messages_cached(
    conv_id: int,
    content: str,
    limit: int,
    current_user: TokenInfo,
    generation: int,
) -> List[MessageResponse]:
    """Data-only cold path for a channel message search.

    Callers must have already applied the live participant gate. The core
    search enforces it again on this cold path as defence in depth, but that
    check cannot protect a cache hit -- hence the route-level gate.

    ``generation`` is not read here: it exists solely so the credential-
    scoped cache key also carries the conversation's render generation.
    Every message write bumps that generation (see
    ``MessageRepository.invalidate_conversation_cache``), so a page
    memoized before an edit/delete can never be replayed after it.
    """
    messaging = api.get_messaging()
    auth = api.get_auth()

    try:
        messages = []

        # Use messaging module's search (handles encryption via blind index)
        if messaging:

            def _search_messages_sync():
                import src.api as api_module

                db = api_module.get_db()
                try:
                    return messaging.search_messages(
                        user_id=current_user.user_id,
                        conversation_id=conv_id,
                        query=content,
                        limit=limit,
                    )
                finally:
                    if db:
                        db.close()

            messages = await run_in_threadpool(_search_messages_sync)

        # Bulk fetch all author info. This read is independent of the other
        # page enrichments below: it is keyed only by the author ids on the
        # already-authorized search hits, fills the disjoint author username /
        # avatar / badge fields, and never consults (or gates) the attachment,
        # suppression or viewer-scoped poll reads. Move it into the same
        # ``asyncio.gather`` so a slow profile query no longer serializes ahead
        # of them. Its per-field fallback (an empty cache on lookup failure)
        # stays entirely inside this coroutine.
        author_ids = list(set(m.author_id for m in messages))

        async def _resolve_authors() -> dict:
            cache = {}
            if not auth or not author_ids:
                return cache
            try:
                # Bind the reader outside the thread body: the ``auth``
                # narrowing above does not carry into a nested closure.
                read_profiles_bulk = auth.get_user_profiles_bulk

                def _get_users_bulk_sync():
                    import src.api as api_module

                    db = api_module.get_db()
                    try:
                        return read_profiles_bulk(author_ids)
                    finally:
                        if db:
                            db.close()

                users = await run_in_threadpool(_get_users_bulk_sync)
                return {
                    str(uid): {
                        "username": u["username"],
                        "avatar_url": u.get("avatar_url"),
                        "badges": u.get("badges", []),
                    }
                    for uid, u in users.items()
                }
            except Exception as user_error:
                logger.debug(f"search author enrichment failed: {user_error}")
                return cache

        media_mod = api.get_media()
        message_ids = [
            mid for mid in (getattr(m, "id", None) for m in messages) if mid is not None
        ]

        # These enrichment reads are independent: each is keyed only by the
        # message ids the already-authorized search returned, and each produces
        # a disjoint field (attachment metadata, the suppression id set, and
        # the viewer-scoped poll map). Resolve them concurrently so the search
        # hot path pays one threadpool round trip instead of three serialized
        # ones. Every per-field fallback lives inside the helper and is kept.
        author_cache, _, suppressed_ids, poll_results_map = await asyncio.gather(
            _resolve_authors(),
            run_in_threadpool(batch_attachment_file_ids, messages, media_mod=media_mod),
            run_in_threadpool(
                batch_embed_suppressed_ids, message_ids, embeds_mod=api.get_embeds()
            ),
            run_in_threadpool(
                batch_poll_results,
                messages,
                current_user.user_id,
                polls_mod=api.get_polls(),
            ),
        )

        result = []
        for m in messages:
            author_id = m.author_id
            author_info = author_cache.get(str(author_id)) or {}
            result.append(
                _message_to_response(
                    m,
                    author_username=author_info.get("username"),
                    author_avatar_url=author_info.get("avatar_url"),
                    author_badges=author_info.get("badges"),
                    media_mod=media_mod,
                    viewer_user_id=current_user.user_id,
                    suppress_embeds=getattr(m, "id", None) in suppressed_ids,
                    poll_results_data=poll_results_map,
                )
            )

        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Failed to search messages in conversation {conv_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/channels/{channel_id}/messages/search",
    response_model=List[MessageResponse],
    summary="Search messages",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid channel ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Channel not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def search_messages(
    channel_id: str,
    # A search term is fed to the messaging engine's (blind-index) query
    # builder; an unbounded string lets a caller force an arbitrarily large
    # index scan / allocation. Real search terms are short, so cap at the
    # boundary rather than trusting the engine to bound its own input.
    content: str = Query(..., max_length=200, description="Search query"),
    limit: int = Query(default=25, ge=1, le=100),
    current_user: TokenInfo = Depends(get_current_user),
) -> List[MessageResponse]:
    """Search messages in a channel by content."""
    servers_mod = api.get_servers()
    messaging = api.get_messaging()

    try:
        try:
            cid = parse_id(channel_id, "channel_id")
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid channel ID"}},
            )

        # Resolve channel_id to conversation_id for server channels.
        channel = None
        if servers_mod:
            channel = _search_get_channel(servers_mod, cid, current_user.user_id)

        # Message routes also accept a server channel's linked conversation id
        # as the URL id. get_channel/channel_exists only know channel ids, so
        # they report "not a channel" for that alias and the code below would
        # treat it as a DM -- skipping the live messages.read gate that runs
        # before the cached read. Resolve the alias membership-agnostically and
        # re-gate on the REAL channel (see _require_edit_channel_view for the
        # same pattern). The authoritative service layer enforces this too, for
        # callers that bypass the route; this live check additionally protects
        # a warm search cache entry.
        alias_channel_id = None
        if channel is None and servers_mod:
            reverse = getattr(servers_mod, "get_channel_by_conversation", None)
            # A wired, initialized server store can contain a private-channel
            # conversation-id alias. On this path we cannot tell such an alias
            # from a genuine DM by any other means, so the reverse lookup MUST
            # prove the absence of a backing channel. Treating an unproven
            # lookup (missing API, raised error, corrupt row) as "no backing
            # channel" would skip the live messages.read gate below and serve a
            # warm private result page -- fail closed instead. A wired-but-
            # uninitialized store has no channel table, so a DM is the only
            # possibility there and must not be over-denied.
            if getattr(servers_mod, "_setup_complete", True) is not False:
                if not callable(reverse):
                    raise _not_found()
                try:
                    backing = _search_reverse(servers_mod, cid)
                except Exception as lookup_error:
                    logger.debug(
                        f"message search backing-channel lookup failed for {cid}: "
                        f"{lookup_error}"
                    )
                    raise _not_found()
                if backing:
                    raw_id = (
                        backing.get("id")
                        if isinstance(backing, dict)
                        else getattr(backing, "id", None)
                    )
                    if raw_id is None:
                        raise _not_found()
                    try:
                        alias_channel_id = int(raw_id)
                    except (TypeError, ValueError):
                        raise _not_found()
                    channel = _search_get_channel(
                        servers_mod, alias_channel_id, current_user.user_id
                    )
            # A clean `None` backing result is a genuine DM/group: no server
            # channel to gate, and the participation check below still applies.

        # A server channel's messages require a per-channel read grant, not
        # merely membership of the parent server. The participant check below
        # (is_participant) only proves DM participation or server membership,
        # so on its own it lets a member read a channel whose ``messages.read``
        # is denied by a role/channel override -- the same hole the channel
        # message *listing* path closes with require_permission. Check the
        # channel grant live here, before the cached read, and fail closed when
        # the backing channel or its permission cannot be established.
        channel_exists = getattr(servers_mod, "channel_exists", None)
        is_server_channel = alias_channel_id is not None or (
            _search_channel_exists(servers_mod, cid)
            if callable(channel_exists)
            else channel is not None
        )
        if is_server_channel:
            if servers_mod is None or channel is None:
                raise _not_found()
            server_id = getattr(channel, "server_id", None)
            if not server_id:
                raise _not_found()
            # Gate the REAL backing channel id, not the URL alias, so the
            # permission lookup targets the id the channel table knows.
            gate_channel_id = alias_channel_id if alias_channel_id is not None else cid
            try:
                can_read = bool(
                    servers_mod.has_permission(
                        current_user.user_id,
                        server_id,
                        "messages.read",
                        gate_channel_id,
                    )
                )
            except Exception as perm_error:
                logger.debug(
                    f"message search read-permission check failed for channel "
                    f"{cid}: {perm_error}"
                )
                can_read = False
            if not can_read:
                raise _not_found()
            conv_id = getattr(channel, "conversation_id", None) or cid
        else:
            # DM / group conversation: no separate channel grant applies; the
            # participant gate below is the visibility boundary. A bot token
            # carries its owner's user_id, so that gate would treat the bot as
            # its owner -- deny bot credentials on private conversations (and
            # enforce the bot's declared read scope) before searching.
            require_bot_server_channel_scope(current_user, cid, servers_mod)
            conv_id = cid

        # LIVE GATE before the cached read. The participant check used to live
        # only inside the @cached handler (and inside core.search_messages), so
        # a viewer kicked from the channel/server kept receiving their old hits
        # for the whole 60s cache TTL. Run the same membership check on every
        # request, including cache hits, and fail closed if it cannot be
        # established. When there is no messaging module there is no data to
        # leak: the data-only helper returns an empty page as before.
        if messaging is not None:
            try:
                allowed = bool(messaging.is_participant(conv_id, current_user.user_id))
            except Exception as gate_error:
                logger.debug(
                    f"message search participant check failed for conv {conv_id}: "
                    f"{gate_error}"
                )
                allowed = False
            if not allowed:
                raise _not_found()

        return await _search_messages_cached(
            conv_id=conv_id,
            content=content,
            limit=limit,
            current_user=current_user,
            generation=get_render_generation(conv_id),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Failed to search messages in channel {channel_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
