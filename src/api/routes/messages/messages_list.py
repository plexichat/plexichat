"""
Message list routes - Fetching lists of messages (channel messages, pinned messages).
"""

import asyncio

from src.core.security.hardening import parse_id

from typing import Any, Dict, List, cast
from fastapi import APIRouter, HTTPException, Depends, Query
from starlette.concurrency import run_in_threadpool

import src.api as api
import utils.logger as logger
from src.core.database import cached
from src.core.base import SnowflakeID
from src.core.database.cache.request_local import coalesced_cache_get
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.schemas.messages import MessageResponse
from src.api.schemas.common import ErrorResponse
from src.core.servers.exceptions import (
    ServerNotFoundError,
    ChannelNotFoundError,
    ChannelAccessDeniedError,
    ChannelTypeError,
    PermissionDeniedError,
)
from src.core.messaging.exceptions import (
    ConversationNotFoundError,
    ConversationAccessDeniedError,
)
from src.core.messaging.render_generation import get as get_render_generation
from src.api.routes.users.helpers import authenticated_cache_key
from .render_cache import get_render_cache
from .helpers import (
    _message_to_response,
    batch_attachment_file_ids,
    batch_embed_suppressed_ids,
    batch_poll_results,
    require_bot_server_channel_scope,
    require_snowflake,
)

router = APIRouter(tags=["Messages"])


def _channel_messages_not_found() -> HTTPException:
    return HTTPException(
        status_code=404,
        detail={"error": {"code": 404, "message": "Channel not found"}},
    )


def _is_tombstoned_conversation(cid: SnowflakeID, servers_mod: Any) -> bool:
    """True only when the conversation row explicitly carries ``deleted = 1``.

    A deleted server channel's reverse lookup filters ``deleted = 0``, so its
    linked conversation-id alias looks like a genuine DM to the probes in
    ``_require_channel_messages_view``. This guarded probe lets that gate deny
    the alias before the cached message page is served. It only reports an
    explicit tombstone and stays silent when the store is unavailable, so an
    unwired/uninitialized deployment (where no channel table exists) still
    treats genuine DMs as DMs.
    """
    try:
        db = api.get_db()
    except Exception:
        db = None
    if db is None:
        db = getattr(servers_mod, "_db", None)
    if db is None:
        return False
    try:
        row = db.fetch_one(
            "SELECT deleted FROM msg_conversations WHERE id = ?", (int(cid),)
        )
    except Exception:
        return False
    return bool(row and row.get("deleted"))


def _messages_channel_key(channel_id: SnowflakeID, user_id: SnowflakeID) -> str:
    """Request-local memo key for a viewer's channel resolution."""
    return f"channel_messages:channel:{int(channel_id)}:{int(user_id)}"


def _messages_channel_exists_key(channel_id: SnowflakeID) -> str:
    """Request-local memo key for a membership-agnostic existence probe."""
    return f"channel_messages:exists:{int(channel_id)}"


def _messages_reverse_key(channel_id: SnowflakeID) -> str:
    """Request-local memo key for a conversation-id -> channel reverse lookup."""
    return f"channel_messages:reverse:{int(channel_id)}"


def _resolve_messages_channel(
    servers_mod: Any, channel_id: SnowflakeID, user_id: SnowflakeID
) -> Any:
    """Resolve ``get_channel`` at most once per request for message lists.

    The live view gate is a FastAPI dependency, so it runs before the cached
    message-page body. For a conversation-id URL the body re-runs the same gate
    on its DM fallback, issuing ``get_channel`` a second time for the same
    (channel, viewer) identity. Both steps now share a request-local memo, so
    the second resolution is served from a per-request dict instead of another
    channel-row GET, membership query and ``channels.view`` walk. ``None`` (a
    denial or a DM) is memoised too; exceptions are never memoised and still
    reach the gate's fail-closed mapping. The memo lives only for this request
    and is keyed by full identity, so no verdict crosses a viewer boundary.
    """
    get_channel = getattr(servers_mod, "get_channel", None)
    if not callable(get_channel):
        return None
    return coalesced_cache_get(
        _messages_channel_key(channel_id, user_id),
        loader=lambda: get_channel(channel_id, user_id),
    )


def _messages_channel_exists(servers_mod: Any, channel_id: SnowflakeID) -> Any:
    """Resolve the membership-agnostic ``channel_exists`` probe once per request."""
    channel_exists = getattr(servers_mod, "channel_exists", None)
    if not callable(channel_exists):
        return None
    return coalesced_cache_get(
        _messages_channel_exists_key(channel_id),
        loader=lambda: bool(channel_exists(channel_id)),
    )


def _resolve_messages_channel_by_conversation(
    servers_mod: Any, channel_id: SnowflakeID
) -> Any:
    """Resolve ``get_channel_by_conversation`` once per request (alias probe)."""
    reverse = getattr(servers_mod, "get_channel_by_conversation", None)
    if not callable(reverse):
        return None
    return coalesced_cache_get(
        _messages_reverse_key(channel_id),
        loader=lambda: reverse(channel_id),
    )


def _require_channel_messages_view(
    cid: SnowflakeID, user_id: SnowflakeID, servers_mod: Any
) -> None:
    """Fail closed when ``cid`` addresses a server channel the caller can't view.

    ``get_channel`` returns ``None`` (rather than raising) when ``channels.view``
    is denied, which the servers message reader surfaces as
    ``ChannelNotFoundError``. The list route treats that as "not a server
    channel" and falls back to the messaging service, where participation is
    granted to every server member -- independent of ``channels.view``. The URL
    id may also be the channel's linked *conversation* id, so gate both spellings
    membership-agnostically before any private page can be served.

    The cached page body re-runs this gate on its DM fallback, so the channel
    resolutions below are coalesced within the request. That removes the repeat
    lookup without weakening the live decision: the gate still denies on every
    request, and a failed lookup is never memoised as a grant.
    """
    if not servers_mod:
        # The backing-channel/alias lookup cannot be evaluated without the
        # servers module. A private-channel alias can exist in the DB
        # independently of that module, so skipping this gate would let a
        # member denied channels.view page through private-channel messages.
        # Deny instead; a wired store with no backing channel still allows a
        # genuine DM below.
        raise _channel_messages_not_found()
    get_channel = getattr(servers_mod, "get_channel", None)
    channel_exists = getattr(servers_mod, "channel_exists", None)
    reverse = getattr(servers_mod, "get_channel_by_conversation", None)

    # 1) cid used directly as a channel id. The resolution is coalesced with
    # the cached body's re-check so a DM URL does not pay for the same channel
    # row / membership / view walk twice in one request.
    if callable(get_channel):
        try:
            if _resolve_messages_channel(servers_mod, cid, user_id) is not None:
                return  # live view grant on the addressed channel
        except Exception:
            raise _channel_messages_not_found()
    if callable(channel_exists):
        try:
            if _messages_channel_exists(servers_mod, cid):
                raise _channel_messages_not_found()
        except HTTPException:
            raise
        except Exception:
            # Cannot prove it is NOT a server channel; fall through to the
            # reverse lookup rather than serving a possibly private page.
            pass

    # 2) cid used as the linked conversation id (server-channel alias).
    if callable(reverse):
        try:
            channel_row = _resolve_messages_channel_by_conversation(servers_mod, cid)
        except Exception:
            raise _channel_messages_not_found()
        if channel_row is not None:
            channel_id = (
                channel_row.get("id") if isinstance(channel_row, dict) else None
            )
            if channel_id is None or not callable(get_channel):
                raise _channel_messages_not_found()
            try:
                if (
                    _resolve_messages_channel(servers_mod, int(channel_id), user_id)
                    is None
                ):
                    raise _channel_messages_not_found()
            except HTTPException:
                raise
            except Exception:
                raise _channel_messages_not_found()
    # A deleted server channel's linked conversation is tombstoned but its
    # reverse lookup filters ``deleted = 0``, so the alias looks like a DM to
    # every probe above. Deny an explicitly tombstoned conversation before the
    # cached message page can be served; the service layer's participation gate
    # also denies it, but the warm in-process/@cached bodies can return without
    # ever calling that gate.
    if _is_tombstoned_conversation(cid, servers_mod):
        raise _channel_messages_not_found()
    # No server channel backs this id: a genuine DM/group conversation whose
    # access is gated by messaging participation.


async def _verify_channel_messages_access(
    channel_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> None:
    """Live view gate that runs before the cached message-list body."""
    try:
        cid = parse_id(channel_id, "channel_id")
    except ValueError:
        return  # the endpoint returns the 400 for a malformed id
    await run_in_threadpool(
        _require_channel_messages_view, cid, current_user.user_id, api.get_servers()
    )


@router.get(
    "/channels/{channel_id}/messages",
    response_model=List[MessageResponse],
    summary="Get channel messages",
    dependencies=[Depends(_verify_channel_messages_access)],
    responses={
        400: {"model": ErrorResponse, "description": "Invalid channel ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Channel not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
# Cache entries for private channel content MUST be partitioned by credential,
# not just by user_id: generate_cache_key() collapses a TokenInfo to
# ``TokenInfo:<user_id>``, and bot tokens carry their owner's user_id. Without
# authenticated_cache_key a bot and its owner collide on the same key, so one
# credential's message page is replayed to the other (cross-credential leak).
# GET /channels/{id}/messages is the hottest shared read in the API. On a
# cold miss every worker re-runs the same message fetch plus author/reaction/
# poll enrichment for the same credential-scoped key, so a hot key expiry
# stampedes the backing store. The sibling reaction-body cache already
# coalesces its cold misses and serves a bounded stale copy while revalidating;
# this body cache was the unguarded half. Take a short, token-guarded claim on
# the shared backend so the fleet computes the page once per burst; bounded
# waiters reuse the published value, and a worker that cannot take the claim
# still computes directly (fail closed -- at least one result is produced).
@cached(
    ttl=10,
    prefix="messages_api",
    key_builder=authenticated_cache_key("messages_api"),
    cross_worker_flight=True,
)
async def get_channel_messages(
    channel_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    before: Any = Query(default=None),
    after: Any = Query(default=None),
    current_user: TokenInfo = Depends(get_current_user),
) -> List[MessageResponse]:
    """
    Get messages in a channel.

    Returns messages with pagination support.
    Works for both server channels and DM conversations.
    """
    servers_mod = api.get_servers()
    messaging = api.get_messaging()
    auth = api.get_auth()

    try:

        def _get_attr(obj: Any, name: str, default: Any = None) -> Any:
            if isinstance(obj, dict):
                return obj.get(name, default)
            return getattr(obj, name, default)

        try:
            cid = parse_id(channel_id, "channel_id")
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid channel ID"}},
            )

        # Pagination cursors are message snowflakes: range-check them like
        # every other id rather than letting bare int() accept negatives or
        # arbitrarily large values into the storage lookup.
        before_id = (
            require_snowflake(before, "before", "Invalid before ID") if before else None
        )
        after_id = (
            require_snowflake(after, "after", "Invalid after ID") if after else None
        )

        # A bot credential must be authorized BEFORE the in-process render
        # cache: that cache is keyed by user_id, and a bot token carries its
        # owner's user_id, so a warm owner page would otherwise be replayed to
        # the bot with the owner's viewer-bound fields (read receipts,
        # reaction "me", poll results, signed attachment URLs) -- and an
        # unscoped or DM-reading bot would bypass its guard entirely.
        require_bot_server_channel_scope(current_user, cid, servers_mod)

        # Bounded in-process LRU of fully normalized pages. The conversation's
        # generation is part of the key, so any message write in this
        # conversation (which bumps it) makes every cached page miss at once.
        # The credential is part of the key too: bot tokens share their
        # owner's user_id, and a page rendered for one credential embeds
        # viewer-bound data that must never be served to the other.
        render_credential = (
            ("bot", str(current_user.account_id), str(current_user.user_id))
            if getattr(current_user, "token_type", "user") == "bot"
            else ("user", str(current_user.user_id))
        )
        render_key = (
            "messages_api",
            render_credential,
            cid,
            limit,
            before_id,
            after_id,
            get_render_generation(cid),
        )
        render_cache = get_render_cache()
        cached_page = render_cache.get(render_key)
        if cached_page is not None:
            return list(cached_page)

        messages = None

        # Try server channel first (more common)
        if servers_mod:
            try:
                # Use run_in_threadpool for synchronous manager call
                messages = await run_in_threadpool(
                    servers_mod.get_channel_messages,
                    user_id=current_user.user_id,
                    channel_id=cid,
                    limit=limit,
                    before_id=before_id,
                    after_id=after_id,
                )
            except (
                ServerNotFoundError,
                ChannelNotFoundError,
                ChannelTypeError,
            ) as e:
                # Expected for any id that is NOT a server text channel (a
                # DM/group conversation id lands here as well), so fall back
                # to the conversation lookup below. Access/permission errors
                # are deliberately NOT caught here: a server channel the
                # caller cannot view must never be re-read through the DM
                # fallback with the channel id used as a conversation id —
                # that bypasses the channel-view permission check. Those
                # errors propagate to the 404 mapping below.
                logger.debug(
                    f"Channel {cid} is not a server text channel "
                    f"({type(e).__name__}); trying conversation lookup"
                )
                messages = None

        # Fallback to DM/Conversation
        if messages is None and messaging:
            # The servers reader's ChannelNotFoundError is ambiguous: it is
            # raised both for "not a server channel" and for a channel the
            # caller cannot view (get_channel returns None on a channels.view
            # deny). Before using the URL id as a conversation id, fail closed
            # if it is a server channel (or its linked-conversation alias) the
            # caller cannot view — messaging participation alone is not enough.
            await run_in_threadpool(
                _require_channel_messages_view, cid, current_user.user_id, servers_mod
            )
            try:
                messages = await run_in_threadpool(
                    messaging.get_messages,
                    user_id=current_user.user_id,
                    conversation_id=cid,
                    limit=limit,
                    before_id=before_id,
                    after_id=after_id,
                )

            except Exception as e:
                if isinstance(
                    e,
                    (
                        ServerNotFoundError,
                        ChannelNotFoundError,
                        ConversationNotFoundError,
                        ConversationAccessDeniedError,
                    ),
                ):
                    raise HTTPException(
                        status_code=404,
                        detail={"error": {"code": 404, "message": "Channel not found"}},
                    )
                raise

        if messages is None:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Channel not found"}},
            )

        # Defense in depth: a storage backend that ignores the LIMIT (or a
        # compromised/corrupt row set) must not turn into an unbounded
        # enrichment fan-out or response. The route already caps ``limit`` at
        # 100; slice again so the invariant holds even for a misbehaving
        # manager. Valid callers see byte-identical output.
        messages = messages[: min(limit, 100)]

        # Bulk fetch all author usernames and avatars in single query (avoids N+1)
        author_ids = list(
            {
                int(author_id)
                for author_id in (_get_attr(m, "author_id") for m in messages)
                if author_id is not None
            }
        )
        author_cache = {}  # {str(user_id): {"username": str, "avatar_url": str, "badges": list}}

        # These three enrichment reads are independent: each is keyed only by
        # the message rows the already-authorized channel lookup returned (plus
        # the verified viewer id for the poll map), and each fills a disjoint
        # field. Resolving them together under asyncio.gather removes three
        # serialized threadpool round trips from the message-list hot path.
        # Every per-field fallback lives inside its own helper/coroutine and
        # stays intact, as does the viewer id that scopes poll authz.
        async def _resolve_authors() -> dict:
            cache = {}
            if not auth or not author_ids:
                return cache
            try:
                users = await run_in_threadpool(auth.get_user_profiles_bulk, author_ids)
                # Ensure all keys are strings for consistent lookup
                cache = {
                    str(uid): {
                        "username": u["username"],
                        "avatar_url": u.get("avatar_url"),
                        "badges": u.get("badges", []),
                    }
                    for uid, u in users.items()
                }
            except Exception as user_error:
                logger.debug(f"message list author enrichment failed: {user_error}")
            return cache

        # Get media module once (URL signing + attachment hydration below).
        media_mod = api.get_media()

        async def _resolve_attachment_file_ids() -> bool:
            # Resolve attachment file ids in one batched lookup so serialization
            # never falls back to a per-attachment get_file_by_filename() query.
            # Shared with the pins/search routes, which had the same N+1. The
            # helper reports whether the bulk pass covered every filename on
            # the page; the serializer then skips a redundant per-item retry.
            return bool(
                await run_in_threadpool(
                    batch_attachment_file_ids, messages, media_mod=media_mod
                )
            )

        async def _resolve_poll_results():
            # Resolve every poll on the page for this viewer in ONE bounded
            # batch instead of one get_results() call per poll-bearing message.
            return await run_in_threadpool(
                batch_poll_results,
                messages,
                current_user.user_id,
                polls_mod=api.get_polls(),
            )

        author_cache, attachments_bulk_checked, poll_results_map = await asyncio.gather(
            _resolve_authors(),
            _resolve_attachment_file_ids(),
            _resolve_poll_results(),
        )

        # Fetch reactions for all messages in a single batch query (avoids N+1)
        reactions_module = api.get_reactions()
        reactions_cache = {}
        if reactions_module and messages:
            try:
                message_ids = [
                    mid
                    for mid in (_get_attr(m, "id") for m in messages)
                    if mid is not None
                ]
                reactions_cache = reactions_module.get_reactions_batch(
                    current_user.user_id, message_ids
                )
            except Exception:
                # Fallback to empty reactions if batch fails
                reactions_cache = {
                    mid: []
                    for mid in (_get_attr(m, "id") for m in messages)
                    if mid is not None
                }

        # Bulk fetch reader information for messages authored by current user (sender only)
        # This eliminates the N+1 problem in _message_to_response
        readers_cache = {}  # {str(message_id): [username, ...]}
        if messaging and auth and messages:
            try:
                # Only check messages authored by current user
                own_message_ids = []
                for m in messages:
                    mid = _get_attr(m, "id")
                    author_id = _get_attr(m, "author_id")
                    if mid is None or author_id is None:
                        continue
                    if int(author_id) == int(current_user.user_id):
                        own_message_ids.append(mid)

                if own_message_ids:
                    reader_ids_map = await run_in_threadpool(
                        messaging.get_batch_reader_ids,
                        current_user.user_id,
                        own_message_ids,
                    )

                    # Collect all unique reader IDs to fetch usernames in bulk
                    all_reader_ids = set()
                    for r_ids in reader_ids_map.values():
                        all_reader_ids.update(r_ids)

                    if all_reader_ids:
                        reader_users = await run_in_threadpool(
                            auth.get_user_profiles_bulk, list(all_reader_ids)
                        )
                        # Use string keys for robust lookup
                        reader_users_str = {
                            str(uid): u for uid, u in reader_users.items()
                        }

                        # Build the readers cache with ReaderInfo objects
                        for mid, r_ids in reader_ids_map.items():
                            readers_cache[str(mid)] = [
                                {
                                    "id": str(rid),
                                    "username": reader_users_str[str(rid)]["username"],
                                    "avatar_url": reader_users_str[str(rid)].get(
                                        "avatar_url"
                                    ),
                                }
                                for rid in r_ids
                                if str(rid) in reader_users_str
                            ]
            except Exception as e:
                logger.warning(f"Failed to bulk fetch reader info: {e}")

        # Resolve embed suppression for the whole page in one query instead of
        # one are_embeds_suppressed() call per message during serialization.
        suppressed_ids = batch_embed_suppressed_ids(
            [mid for mid in (_get_attr(m, "id") for m in messages) if mid is not None],
            embeds_mod=api.get_embeds(),
        )

        # Poll results were resolved together with the other page enrichment
        # reads above (still viewer-scoped and unchanged); see the gather near
        # the start of the enrichment block.

        result = []
        for m in messages:
            try:
                # Robust lookup using string keys
                author_id = _get_attr(m, "author_id")
                mid = _get_attr(m, "id")
                author_info = author_cache.get(str(author_id)) or {}

                result.append(
                    _message_to_response(
                        m,
                        author_username=author_info.get("username"),
                        author_avatar_url=author_info.get("avatar_url"),
                        author_badges=author_info.get("badges"),
                        reactions_data=reactions_cache.get(mid, []),
                        read_by_data=readers_cache.get(str(mid)),
                        media_mod=media_mod,
                        viewer_user_id=current_user.user_id,
                        suppress_embeds=mid in suppressed_ids,
                        poll_results_data=poll_results_map,
                        attachment_filenames_bulk_checked=attachments_bulk_checked,
                    )
                )
            except Exception as message_error:
                logger.warning(
                    f"Skipping malformed message in channel {channel_id}: {message_error}"
                )

        render_cache.put(render_key, result)
        return result
    except HTTPException:
        raise
    except (ChannelAccessDeniedError, PermissionDeniedError):
        # A server channel the caller may not view is indistinguishable from
        # a missing one at this boundary — never disclose its existence or
        # fall back to the DM path with the channel id.
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Channel not found"}},
        )
    except Exception as e:
        logger.error(
            f"Failed to get messages for channel {channel_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


def _pins_channel_cache_key(channel_id: SnowflakeID, user_id: SnowflakeID) -> str:
    """Request-local memo key for the pins channel-resolution decision."""
    return f"pins:channel:{int(channel_id)}:{int(user_id)}"


def _resolve_pins_channel(
    servers_mod: Any, channel_id: SnowflakeID, user_id: SnowflakeID
) -> Any:
    """Resolve ``get_channel`` at most once per request for the pins route.

    The live access gate (``_verify_pinned_channel_access``) and the cached
    endpoint body both need the *same* ``get_channel(channel_id, user_id)``
    decision. Outside the memo they each pay a Valkey channel-row GET, a DB
    membership query and the ``channels.view`` permission walk. The
    request-local store coalesces the second lookup into the first; it lives
    only for this ASGI request (see ``request_local``), never crosses the
    request boundary, and memoises the exact value the authoritative resolver
    returned -- including ``None`` and exceptions -- so it never widens a grant.
    """
    return coalesced_cache_get(
        _pins_channel_cache_key(channel_id, user_id),
        loader=lambda: servers_mod.get_channel(channel_id, user_id),
    )


async def _verify_pinned_channel_access(
    channel_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> None:
    """Re-check channel view access on *every* pins request, before the cache.

    ``get_pinned_messages`` is wrapped in a 120s ``@cached`` body. Previously
    the only access check lived inside that cached function, so a viewer whose
    channel/server access was revoked kept receiving the warm private pin list
    until the entry expired. FastAPI resolves route dependencies before calling
    the endpoint, so this gate runs on cache hits and misses alike. It denies
    any server channel the caller can no longer resolve through ``get_channel``
    while leaving genuine DM conversation ids (which are not server channels)
    to the messaging service's participation check in the cached loader.
    """
    try:
        cid = parse_id(channel_id, "channel_id")
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid channel ID"}},
        ) from None

    servers_mod = api.get_servers()
    if not servers_mod:
        # The reverse lookup cannot be evaluated without the servers module.
        # A private-channel alias can exist in the DB independently of that
        # module, so skipping this cached-body gate would keep serving a warm
        # private pin list to a viewer whose channel access was revoked. Deny
        # instead; a wired store with no backing channel still allows a genuine
        # DM to the messaging participation check in the cached loader.
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Channel not found"}},
        )

    try:
        channel = await run_in_threadpool(
            _resolve_pins_channel, servers_mod, cid, current_user.user_id
        )
    except (ChannelAccessDeniedError, PermissionDeniedError) as exc:
        logger.debug(f"pins channel access denied for {cid}: {exc}")
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Channel not found"}},
        ) from None
    except (ServerNotFoundError, ChannelNotFoundError):
        # The lookup itself says the id is not a server channel; the DM path
        # below remains available.
        return
    except Exception as exc:
        # An unproven lookup must never fall through to a cached private body.
        logger.debug(f"pins channel access probe failed for {cid}: {exc}")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        ) from None

    if channel is not None:
        return  # live access proven for this credential

    # The URL id may be the channel's *conversation* id: message routes accept
    # that alias, but get_channel/channel_exists only recognise channel ids and
    # would treat the alias as a DM. Resolve it membership-agnostically; if it
    # backs a server channel, require a live view grant on THAT channel before
    # any cached pin body can be served. Mirrors the pin/unpin route fix.
    reverse = getattr(servers_mod, "get_channel_by_conversation", None)
    if callable(reverse):
        try:
            backing = await run_in_threadpool(reverse, cid)
        except Exception as exc:
            logger.debug(f"pins conversation reverse lookup failed for {cid}: {exc}")
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            ) from None
        if backing is not None:
            try:
                real_channel_id = int(cast(Any, backing)["id"])
            except (KeyError, TypeError, ValueError, IndexError):
                raise HTTPException(
                    status_code=500,
                    detail={"error": {"code": 500, "message": "Internal server error"}},
                ) from None
            try:
                real_channel = await run_in_threadpool(
                    _resolve_pins_channel,
                    servers_mod,
                    real_channel_id,
                    current_user.user_id,
                )
            except (ChannelAccessDeniedError, PermissionDeniedError) as exc:
                logger.debug(f"pins backing channel access denied for {cid}: {exc}")
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Channel not found"}},
                ) from None
            except Exception as exc:
                logger.debug(f"pins backing channel probe failed for {cid}: {exc}")
                raise HTTPException(
                    status_code=500,
                    detail={"error": {"code": 500, "message": "Internal server error"}},
                ) from None
            if real_channel is None:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Channel not found"}},
                )
            return  # live access proven on the real backing channel

    # get_channel returns None both for "not a server channel" and for "user
    # lost access". Only a membership-agnostic existence probe may tell them
    # apart; if it cannot, fail closed instead of serving a warm private page.
    try:
        exists = await run_in_threadpool(servers_mod.channel_exists, cid)
    except Exception as exc:
        logger.debug(f"pins channel existence probe failed for {cid}: {exc}")
        exists = True
    if exists:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Channel not found"}},
        )


@router.get(
    "/channels/{channel_id}/pins",
    response_model=List[MessageResponse],
    summary="Get pinned messages",
    dependencies=[Depends(_verify_pinned_channel_access)],
    responses={
        400: {"model": ErrorResponse, "description": "Invalid channel ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Channel not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
@cached(
    ttl=120,
    prefix="channel_pins_api",
    key_builder=authenticated_cache_key("channel_pins_api"),
    # A cold pins page runs the channel resolution, the participant/view
    # gates, the pinned-message join and the author/reaction/poll/embed
    # fan-out. On expiry N clients of one channel miss together; coalescing
    # them keeps exactly one of those pages running per key.
    single_flight=True,
)
async def get_pinned_messages(
    channel_id: str,
    # Pins used to be returned in full with no bound. A channel with a very
    # large pin set produced an unbounded response plus unbounded author/
    # reaction enrichment work. Cap the list at the route before any of that
    # fan-out; callers that need more can page with the channel message list.
    limit: int = Query(default=100, ge=1, le=200),
    current_user: TokenInfo = Depends(get_current_user),
) -> List[MessageResponse]:
    """Get pinned messages in a channel (bounded)."""
    messaging = api.get_messaging()
    servers_mod = api.get_servers()
    auth = api.get_auth()

    try:
        try:
            cid = parse_id(channel_id, "channel_id")
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid channel ID"}},
            )

        messages = []
        resolved_server_channel = False

        if servers_mod:

            def _get_channel_sync():
                import src.api as api_module

                db = api_module.get_db()
                try:
                    # Reuse the resolution already performed by the live gate
                    # earlier in this request instead of paying for get_channel
                    # a second time (Valkey row GET + membership query + perm).
                    return _resolve_pins_channel(servers_mod, cid, current_user.user_id)
                finally:
                    if db:
                        db.close()

            channel = await run_in_threadpool(_get_channel_sync)
            conversation_id = (
                getattr(channel, "conversation_id", None) if channel else None
            )
            if channel:
                # This is a server channel: pins come exclusively from its
                # linked conversation. An EMPTY pin list must stay empty —
                # never re-query with the server channel id as a conversation
                # id (that pseudo-conversation lookup raises and 500s).
                resolved_server_channel = True
                if conversation_id and messaging:

                    def _get_pins_sync():
                        import src.api as api_module

                        db = api_module.get_db()
                        try:
                            # Thread the route page size into the storage
                            # read (SQL LIMIT) instead of fetching the
                            # 200-row ceiling and slicing ``[:limit]`` here.
                            return messaging.get_pinned_messages(
                                current_user.user_id, conversation_id, limit=limit
                            )
                        finally:
                            if db:
                                db.close()

                    messages = await run_in_threadpool(_get_pins_sync) or []

        if not messages and not resolved_server_channel and messaging:
            # This branch is only reached for ids that did not resolve to a
            # server channel the caller can view: a genuine DM/group (or an
            # unprovable id). Bot credentials must not read the owner's
            # private conversations here.
            require_bot_server_channel_scope(current_user, cid, servers_mod)

            def _get_pins_sync():
                import src.api as api_module

                db = api_module.get_db()
                try:
                    return messaging.get_pinned_messages(
                        current_user.user_id, cid, limit=limit
                    )
                finally:
                    if db:
                        db.close()

            messages = await run_in_threadpool(_get_pins_sync) or []

        # Bound the fan-out (author profiles, reactions) and the response to
        # at most ``limit`` pins regardless of what the storage layer returns.
        messages = messages[:limit]

        # These enrichment reads are independent: each is keyed only by the
        # message rows the already-authorized pins lookup returned (plus the
        # verified viewer id for the poll map) and fills a disjoint field.
        # Gathering them removes three serialized threadpool round trips from
        # the pins hot path. Every per-field fallback lives inside its helper
        # and stays intact, as does the viewer id used for poll authz.
        async def _resolve_attachment_file_ids() -> None:
            await run_in_threadpool(
                batch_attachment_file_ids, messages, media_mod=api.get_media()
            )

        async def _resolve_authors() -> dict:
            cache = {}
            ids = {m.author_id for m in messages}
            if not auth or not ids:
                return cache

            # Bind the reader outside the thread body: the ``auth`` narrowing
            # above does not carry into a nested closure.
            read_profiles_bulk = auth.get_user_profiles_bulk

            def _get_users_bulk_sync():
                import src.api as api_module

                db = api_module.get_db()
                try:
                    return read_profiles_bulk(list(ids))
                finally:
                    if db:
                        db.close()

            users = await run_in_threadpool(_get_users_bulk_sync)
            return {
                int(uid): {
                    "username": u.get("username"),
                    "avatar_url": u.get("avatar_url"),
                    "badges": u.get("badges", []),
                }
                for uid, u in users.items()
            }

        async def _resolve_poll_results():
            return await run_in_threadpool(
                batch_poll_results,
                messages,
                current_user.user_id,
                polls_mod=api.get_polls(),
            )

        async def _resolve_suppressed_ids() -> set:
            # This read is independent of the other page enrichments: it is
            # keyed only by the message ids the already-authorized pins lookup
            # returned and fills the disjoint ``suppress_embeds`` field. The
            # batch helper keeps its own per-id fallback, so a slow embeds
            # query no longer serializes behind the other reads.
            return await run_in_threadpool(
                batch_embed_suppressed_ids,
                [m.id for m in messages if getattr(m, "id", None) is not None],
                embeds_mod=api.get_embeds(),
            )

        results = await asyncio.gather(
            _resolve_attachment_file_ids(),
            _resolve_authors(),
            _resolve_poll_results(),
            _resolve_suppressed_ids(),
            return_exceptions=True,
        )
        _, author_cache, poll_results_map, suppressed_ids = results
        # Preserve the original failure ordering: a failed suppression read
        # aborted only after the other three enrichment reads had resolved.
        for result in results:
            if isinstance(result, BaseException):
                raise result
        # Past the failure check the gather results are the enrichment values.
        author_cache = cast(Dict[Any, Any], author_cache)
        poll_results_map = cast(Dict[int, Any], poll_results_map)
        result = []
        for m in messages:
            author_id = m.author_id
            info = author_cache.get(author_id, {})
            result.append(
                _message_to_response(
                    m,
                    info.get("username"),
                    info.get("avatar_url"),
                    author_badges=info.get("badges"),
                    media_mod=api.get_media(),
                    viewer_user_id=current_user.user_id,
                    suppress_embeds=m.id in suppressed_ids,
                    poll_results_data=poll_results_map,
                )
            )

        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get pinned messages for channel {channel_id}: {e}")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
