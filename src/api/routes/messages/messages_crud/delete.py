"""
Mixin providing message deletion route handlers.

Includes delete-message and related removal operations.
"""

from src.core.security.hardening import parse_id
from src.api.routes.users.helpers import require_user_token

import json

from fastapi import HTTPException, Depends, Body

import src.api as api
import utils.logger as logger
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.schemas.common import SuccessResponse
from src.api.schemas.messages import BulkDeleteRequest
from src.core.messaging.exceptions import (
    MessageNotFoundError,
    MessageAccessDeniedError,
    InvalidContentError,
    ContentTooLongError,
)
from src.core.servers.exceptions import (
    ServerNotFoundError,
    ChannelNotFoundError,
    ChannelAccessDeniedError,
    PermissionDeniedError,
)


from src.api.routes.messages.helpers import _set_attr, require_snowflake

# Reuse the canonical live channel-view gate already enforced by the
# get-message-by-id route. Without it, conversation participation (granted to
# every server member) is incorrectly treated as permission to delete, so a
# member denied view on a private channel could still delete messages there.
from .retrieve import _require_channel_view
from .base import MessagesCRUDBase
from .broadcast import BroadcastMixin


class DeleteMixin(BroadcastMixin, MessagesCRUDBase):
    async def delete_message(
        self,
        channel_id: str,
        message_id: str,
        current_user: TokenInfo = Depends(get_current_user),
    ) -> SuccessResponse:
        """
        Delete a message.

        Deletes the message. The author, a conversation OWNER/ADMIN, or a
        server moderator (``messages.manage``) can delete. The URL channel
        must be the message's actual channel: a mismatch returns the same
        404 a nonexistent message produces.
        """
        # A bot token's user_id is its human owner; editing/deleting
        # messages is an owner-scoped mutation. Reject bot credentials
        # before any read/write, as transcript export and read receipts
        # already do.
        require_user_token(current_user)
        messaging = api.get_messaging()
        if not messaging:
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {"code": 500, "message": "Messaging module not available"}
                },
            )

        try:
            try:
                url_cid = parse_id(channel_id, "channel_id")
                # The delete target is an untrusted snowflake; range-check it
                # before resolving or mutating the message.
                mid = require_snowflake(message_id, "message_id", "Invalid message ID")
            except ValueError:
                raise HTTPException(
                    status_code=400,
                    detail={"error": {"code": 400, "message": "Invalid message ID"}},
                )

            msg = messaging.get_message(current_user.user_id, mid)
            if not msg:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Message not found"}},
                )
            self._ensure_message_in_channel(
                msg,
                self._resolve_channel_scope(
                    url_cid, current_user.user_id, api.get_servers()
                ),
            )
            # Participation only proves server membership, not the right to
            # view this channel. Enforce the live per-channel view gate before
            # any mutation, exactly as the GET-by-id route does.
            _delete_verdict = _require_channel_view(
                url_cid, current_user.user_id, api.get_servers()
            )
            if not isinstance(_delete_verdict, dict):
                _delete_verdict = None

            cid = int(getattr(msg, "conversation_id"))

            messaging.delete_message(current_user.user_id, mid)

            metadata = getattr(msg, "metadata", None)
            if metadata and isinstance(metadata, str):
                try:
                    metadata = json.loads(metadata)
                except Exception:
                    metadata = None
                # ``_message_to_response`` derives this same metadata
                # projection again while building the tombstone response.
                # Cache the one parsed dict back on the message so the delete
                # request pays a single derivation per stored value (build
                # stage here + projection in the serializer). The dict is a
                # faithful projection of the stored JSON, so the tombstone
                # response bytes and poll/authz decisions are unchanged.
                _set_attr(msg, "metadata", metadata)

            if isinstance(metadata, dict) and metadata.get("poll_id"):
                polls_module = api.get_polls()
                if polls_module:
                    try:
                        polls_module.delete_poll(
                            current_user.user_id, int(metadata["poll_id"])
                        )
                    except Exception as poll_error:
                        logger.debug(
                            f"poll close on message delete failed: {poll_error}"
                        )

            servers_mod = api.get_servers()

            # Hand the gate's already-resolved verdict to both broadcasts
            # (mirroring the edit route) so their resolvers skip duplicate
            # get_channel/channel_exists probes. Scalars only: the
            # broadcasts run as background tasks. An unproven verdict (None)
            # keeps the resolvers' fail-closed probes.
            _bcast_server_id = None
            _bcast_channel_id = None
            _bcast_non_server = False
            if _delete_verdict is not None:
                try:
                    if _delete_verdict.get("server_id"):
                        _bcast_server_id = int(_delete_verdict["server_id"])
                    if _delete_verdict.get("channel_id"):
                        _bcast_channel_id = int(_delete_verdict["channel_id"])
                    _bcast_non_server = bool(_delete_verdict.get("non_server"))
                except (TypeError, ValueError):
                    _bcast_server_id = None
                    _bcast_channel_id = None
                    _bcast_non_server = False

            # Contract alignment (parity #3): the repository soft-delete
            # keeps a tombstone row that REFETCHES will render, while
            # MESSAGE_DELETE makes live clients remove the element. Both
            # views must agree, so a MESSAGE_UPDATE tombstone
            # (deleted=true, content blanked) is broadcast IN ADDITION to
            # MESSAGE_DELETE. Clients tolerate both events.
            try:
                from src.api.routes.messages.helpers import _message_to_response

                auth = api.get_auth()
                author_username = None
                author_avatar_url = None
                author_badges = []
                if auth:
                    try:
                        user = auth.get_user(int(getattr(msg, "author_id")))
                        if user:
                            author_username = user.username
                            author_avatar_url = getattr(user, "avatar_url", None)
                            author_badges = getattr(user, "badges", []) or []
                    except Exception as badge_error:
                        logger.debug(
                            f"delete broadcast badge lookup failed: {badge_error}"
                        )

                reactions_data = []
                reactions_module = api.get_reactions()
                if reactions_module:
                    try:
                        reactions_data = reactions_module.get_reactions_batch(
                            0, [mid]
                        ).get(mid, [])
                    except Exception:
                        reactions_data = []

                tombstone = _message_to_response(
                    msg,
                    author_username=author_username,
                    author_avatar_url=author_avatar_url,
                    author_badges=author_badges,
                    channel_id=url_cid,
                    reactions_data=reactions_data,
                    # Fan-out broadcast: no per-viewer media signing (the
                    # deleter-bound signatures would be useless to every
                    # other recipient and leak who deleted the message);
                    # attachment URLs stay auth+per-file protected. The
                    # poll is hydrated with the AUTHOR as context viewer
                    # so AFTER_VOTE/AFTER_END results are not leaked to
                    # the deleter's visibility window.
                    poll_viewer_user_id=int(getattr(msg, "author_id"))
                    if getattr(msg, "author_id", None)
                    else None,
                )
                tombstone.content = ""
                tombstone.deleted = True

                await self._broadcast_message_update(
                    tombstone,
                    url_cid,
                    servers_mod,
                    messaging,
                    current_user,
                    conversation_id=cid,
                    preresolved_server_id=_bcast_server_id,
                    preresolved_channel_id=_bcast_channel_id,
                    preresolved_non_server=_bcast_non_server,
                )
            except Exception as e:
                logger.debug(
                    f"Tombstone MESSAGE_UPDATE broadcast skipped for {mid}: {e}"
                )

            await self._broadcast_message_delete(
                mid,
                url_cid,
                cid,
                servers_mod,
                messaging,
                current_user,
                preresolved_server_id=_bcast_server_id,
                preresolved_channel_id=_bcast_channel_id,
                preresolved_non_server=_bcast_non_server,
            )

            return SuccessResponse(success=True, message=None)
        except HTTPException:
            raise
        except Exception as e:
            if isinstance(
                e, (MessageNotFoundError, ServerNotFoundError, ChannelNotFoundError)
            ):
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Message not found"}},
                )
            elif isinstance(e, MessageAccessDeniedError):
                logger.warning(f"Delete denied for message {message_id}")
                raise HTTPException(
                    status_code=403,
                    detail={"error": {"code": 403, "message": "Access denied"}},
                )
            elif isinstance(e, (InvalidContentError, ContentTooLongError)):
                logger.warning(f"Delete rejected for message {message_id}")
                raise HTTPException(
                    status_code=400,
                    detail={"error": {"code": 400, "message": "Invalid request"}},
                )
            elif isinstance(e, (ChannelAccessDeniedError, PermissionDeniedError)):
                logger.warning(f"Delete denied for message {message_id}")
                raise HTTPException(
                    status_code=403,
                    detail={"error": {"code": 403, "message": "Access denied"}},
                )
            logger.error(
                f"Error deleting message {message_id} in channel {channel_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )

    async def bulk_delete_messages(
        self,
        channel_id: str,
        body: BulkDeleteRequest = Body(...),
        current_user: TokenInfo = Depends(get_current_user),
    ) -> SuccessResponse:
        """
        Bulk-delete messages from a channel.

        Only messages that belong to the addressed channel AND that the
        caller may delete (author, conversation OWNER/ADMIN, or server
        ``messages.manage`` moderator) are removed. Emits MESSAGE_DELETE_BULK
        so connected clients remove the messages from the view without a
        refresh.
        """
        # A bot token's user_id is its human owner; editing/deleting
        # messages is an owner-scoped mutation. Reject bot credentials
        # before any read/write, as transcript export and read receipts
        # already do.
        require_user_token(current_user)
        messaging = api.get_messaging()
        if not messaging:
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {"code": 500, "message": "Messaging module not available"}
                },
            )

        try:
            try:
                cid = parse_id(channel_id, "channel_id")
            except ValueError:
                raise HTTPException(
                    status_code=400,
                    detail={"error": {"code": 400, "message": "Invalid channel ID"}},
                )

            raw_ids = list(body.message_ids or [])
            if len(raw_ids) > 100:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": {
                            "code": 400,
                            "message": "Cannot bulk-delete more than 100 messages",
                        }
                    },
                )
            # SnowflakeID already checks numeric shape, but it admits 0 and
            # imposes no 64-bit ceiling; range-check each id before passing the
            # batch to the bulk delete path. This is a pure request-boundary
            # check and must run BEFORE the channel-view gate's DB lookups: a
            # negative/zero/oversized id is malformed whether or not the
            # addressed channel exists, and validating after the gate let a 404
            # from a missing/unwired channel mask the 400 and act as an
            # absent-id oracle keyed on DB state.
            message_ids = [
                require_snowflake(m, "message_id", "Invalid message ID")
                for m in raw_ids
            ]
            if not message_ids:
                return SuccessResponse(success=True, message=None)

            # Bulk delete must not be a bypass of the single-delete view gate:
            # being a participant in a server channel's conversation proves
            # only server membership, not channels.view on a private channel.
            # The id range check above runs first so a malformed id is a 400
            # instead of a 404 that discloses whether the channel exists.
            _bulk_verdict = _require_channel_view(
                cid, current_user.user_id, api.get_servers()
            )
            if not isinstance(_bulk_verdict, dict):
                _bulk_verdict = None
            # Scalars only, resolved before the mutation below: a conclusive
            # DIRECT grant on the addressed channel already proved its
            # server_id in this request, so the MESSAGE_DELETE_BULK emit
            # reuses it instead of re-probing get_channel(cid). Alias,
            # genuine-DM and unproven verdicts keep the probe below exactly
            # as before (guild_id derivation and downstream scope unchanged).
            _bulk_guild_id = None
            _bulk_verdict_resolved = False
            if _bulk_verdict is not None and not _bulk_verdict.get("non_server"):
                try:
                    if int(_bulk_verdict.get("channel_id") or 0) == int(cid) and (
                        _bulk_verdict.get("server_id")
                    ):
                        _bulk_guild_id = int(_bulk_verdict["server_id"])
                        _bulk_verdict_resolved = True
                except (TypeError, ValueError):
                    _bulk_guild_id = None
                    _bulk_verdict_resolved = False

            deleted = messaging.delete_messages_bulk(
                current_user.user_id, cid, message_ids
            )

            if deleted:
                from src.core.events.gateway_emit import emit_message_delete_bulk

                servers_mod = api.get_servers()
                guild_id = _bulk_guild_id if _bulk_verdict_resolved else None
                if not _bulk_verdict_resolved and servers_mod:
                    try:
                        channel = servers_mod.get_channel(cid, current_user.user_id)
                        guild_id = getattr(channel, "server_id", None)
                    except Exception:
                        guild_id = None
                emit_message_delete_bulk(
                    channel_id=cid,
                    message_ids=deleted,
                    guild_id=guild_id,
                    actor_id=current_user.user_id,
                )

            if not deleted:
                return SuccessResponse(
                    success=False,
                    message="No eligible messages were deleted",
                )
            if len(deleted) < len(message_ids):
                return SuccessResponse(
                    success=False,
                    message=(
                        f"Deleted {len(deleted)} of {len(message_ids)} messages; "
                        "the rest were not eligible"
                    ),
                )
            return SuccessResponse(success=True, message=None)
        except HTTPException:
            raise
        except Exception as e:
            if isinstance(e, MessageNotFoundError):
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Message not found"}},
                )
            if isinstance(e, MessageAccessDeniedError):
                logger.warning("Bulk delete denied")
                raise HTTPException(
                    status_code=403,
                    detail={"error": {"code": 403, "message": "Access denied"}},
                )
            if isinstance(e, (InvalidContentError, ContentTooLongError)):
                logger.warning("Bulk delete rejected: batch limit exceeded")
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": {
                            "code": 400,
                            "message": "Cannot bulk-delete more than 100 messages",
                        }
                    },
                )
            if isinstance(e, (ChannelAccessDeniedError, PermissionDeniedError)):
                logger.warning("Bulk delete denied")
                raise HTTPException(
                    status_code=403,
                    detail={"error": {"code": 403, "message": "Access denied"}},
                )
            logger.error(
                f"Error bulk-deleting messages in channel {channel_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )
