"""
Voice handlers - Handle voice-related opcodes (voice state, WebRTC signaling).
"""

from typing import Optional, Dict, Any, Tuple, List, TYPE_CHECKING

import utils.logger as logger
from starlette.concurrency import run_in_threadpool

from src.api.websocket.boundaries import parse_snowflake
from src.api.websocket.connection import Connection
from src.api.websocket.opcodes import GatewayCloseCode, GatewayOpcode
from src.core.events.recipient_cache import RecipientResolutionCache

if TYPE_CHECKING:
    from src.core.servers.manager import ServerManager


# Sentinel for the precomputed-audience parameters on the voice dispatch
# helpers. ``None`` is a valid resolved value (no audience / no server) and
# must NOT trigger a redundant re-resolution, so "not supplied" needs its own
# marker. See ``handle_voice_speaking``.
_UNRESOLVED = object()


# A channel's voice audience is a per-channel property, not a per-frame one,
# so ``_get_typing_recipient_ids`` used to list every server member and run a
# full ``get_channel`` visibility check (channel row + membership +
# permission) per member on EVERY speaking/state frame. Memoize the resolved
# *viewer set* — sender-agnostic, keyed by the servers module identity plus
# (server_id, channel_id) — in the same bounded, short-TTL cache the typing
# DM-participant path uses, so a burst of speaking frames pays one walk. The
# current sender is stripped at read time and the two-way block filter still
# runs on every read, so no sender-specific exclusion is ever baked into a
# shared entry. A membership/permission change propagates within one TTL
# window, and the dispatcher's LIVE per-recipient gate re-checks current
# channel access before either voice frame is sent, so a warm entry can
# never widen the actual delivery audience.
_VOICE_AUDIENCE_TTL_S = 10.0
_MAX_VOICE_AUDIENCE_ENTRIES = 4096
_voice_audience_cache = RecipientResolutionCache(
    max_entries=_MAX_VOICE_AUDIENCE_ENTRIES,
    ttl_seconds=_VOICE_AUDIENCE_TTL_S,
)


def clear_voice_audience_cache() -> None:
    """Drop memoized voice channel audiences (tests / authority rewire)."""
    _voice_audience_cache.clear()


def _parse_channel_id(value: object) -> Optional[int]:
    """Parse a gateway ``channel_id`` through the canonical snowflake gate.

    These handlers used bare ``int()`` on the wire value. That grammar accepts
    Unicode decimal homoglyphs (``"٤٢"``), PEP 515 separators (``"1_0"``) and
    explicit signs, so a token a client or next hop reads as one id can be
    silently reinterpreted as a different one; the CONNECT and STATE_UPDATE
    paths did not even reject non-positive or oversized values, which then
    flowed into repository lookups and cache keys. Every other gateway handler
    routes ids through ``parse_snowflake`` already. Do the same here so an id
    the wire cannot express canonically is refused as a malformed frame before
    any downstream lookup, and the exact 64-bit value is preserved.
    """
    try:
        return parse_snowflake(value, "channel_id")
    except (TypeError, ValueError):
        return None


def _present_bool(payload: Dict[str, Any], key: str) -> Optional[bool]:
    """Return the payload's boolean for ``key``, or ``None`` when absent.

    An absent field is not ``False``: ``VOICE_STATE_UPDATE`` carries several
    independent toggles and a frame may update only one of them. The recording
    consent dialog, for example, sends just ``channel_id`` + ``consented``; a
    ``False`` default would silently unmute, undeafen and stop video/streaming
    for the sender. ``voice.update_voice_state`` treats ``None`` as "leave
    unchanged", so presence is what decides.
    """
    if key not in payload:
        return None
    return bool(payload[key])


def _clamp_volume(raw: Any) -> float:
    """Coerce a client-reported level into a renderable ``0.0``-``1.0`` float.

    The value is forwarded verbatim to every other member of the channel, so a
    string, NaN or an out-of-range number must not reach their UI (the client
    multiplies it into a CSS width). Anything unusable degrades to silence.
    """
    try:
        volume = float(raw)
    except (TypeError, ValueError):
        return 0.0
    if volume != volume:  # NaN
        return 0.0
    if volume == float("inf") or volume == float("-inf"):
        return 0.0
    return max(0.0, min(volume, 1.0))


def _exclude_blocked_voice_recipients(
    actor_id: int, recipients: List[int]
) -> List[int]:
    """Drop recipients with a two-way block relationship to ``actor_id``.

    Voice state and speaking frames are published with an *explicit* recipient
    list, so the event router's DM block filter never sees them. Channel viewers
    are resolved from ``channels.view`` alone and a blocked pair can still share
    a server/voice channel; without this gate a user who blocked the speaker --
    or whom the speaker blocked -- keeps receiving that speaker's voice state
    and speaking frames. ``get_all_blocked_ids`` is the authoritative two-way
    block set. A failed lookup fails closed (withhold the audience); an absent
    relationship module keeps the audience, matching the DM/private-thread
    audience helpers.
    """
    if not recipients:
        return recipients
    import src.api as api

    relationships = api.get_relationships()
    if not relationships:
        return recipients
    # An uninitialized relationships module has no block data at all (the
    # optional module is simply not wired here). Match the DM and typing
    # audience helpers: keep the audience rather than treating "no source" as
    # a failed lookup. Once wired, a lookup failure below still fails closed.
    if (
        getattr(relationships, "_setup_complete", None) is False
        and getattr(relationships, "_manager", None) is None
    ):
        return recipients
    try:
        blocked_ids = {int(x) for x in relationships.get_all_blocked_ids(actor_id)}
    except Exception as e:
        logger.debug(f"voice audience block lookup failed: {e}")
        return []
    return [uid for uid in recipients if int(uid) not in blocked_ids]


class VoiceHandler:
    """Handles voice-related opcodes."""

    def __init__(self, servers_module: Optional["ServerManager"] = None):
        """
        Initialize the voice handler.

        Args:
            servers_module: Servers module for guild data
        """
        self._servers: Optional["ServerManager"] = servers_module

    async def handle_voice_state_update(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle voice state update opcode."""
        if not connection.is_authenticated:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        if not data:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        channel_id = data.get("channel_id")
        # Presence-sensitive: a frame that omits a toggle must leave it alone.
        self_mute = _present_bool(data, "self_mute")
        self_deaf = _present_bool(data, "self_deaf")
        self_video = _present_bool(data, "self_video")
        self_stream = _present_bool(data, "self_stream")
        # Recording consent rides on this opcode: the client's dialog answers
        # ``consented: true`` for yes and ``consented: false`` for no. The
        # field used to be dropped on the floor while
        # ``VoiceCallManager.add_consent`` -- the only writer of
        # ``consented_participants`` -- had no caller, so a recording could
        # never satisfy its every-participant consent gate. A false is a real
        # answer too: it revokes a previously given consent, and a recording
        # that loses one participant's consent is stopped rather than kept.
        # Absent/unknown values are not a decision and change nothing.
        consented_raw = data.get("consented")
        if consented_raw is True or consented_raw == "true":
            consented: Optional[bool] = True
        elif consented_raw is False or consented_raw == "false":
            consented = False
        else:
            consented = None

        parsed_channel_id = _parse_channel_id(channel_id)
        if parsed_channel_id is None:
            logger.warning(f"Invalid channel_id in voice state update: {channel_id!r}")
            return None, None, int(GatewayCloseCode.DECODE_ERROR)
        channel_id = parsed_channel_id

        if not connection.user_id:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        try:
            from src.core import voice

            voice_state = voice.update_voice_state(
                user_id=connection.user_id,
                self_mute=self_mute,
                self_deaf=self_deaf,
                streaming=self_stream,
                video=self_video,
            )

            # SECURITY (Agent 34 M2): derive fan-out from the AUTHORITATIVE
            # DB state's channel. Trusting the client-supplied channel_id let
            # a user in channel A spoof membership events into channel B's
            # viewer set (information disclosure about B).
            authoritative_channel_id = getattr(voice_state, "channel_id", None) or (
                channel_id
            )

            await self._dispatch_voice_state_update(
                user_id=connection.user_id,
                channel_id_for_recipients=authoritative_channel_id,
                event_channel_id=authoritative_channel_id,
                voice_state=voice_state,
            )

            if consented is not None:
                # Delivery must not fail the state update it arrived with:
                # both helpers report False instead of raising, and a consent
                # that cannot be persisted leaves the recording gated shut
                # (an unrecorded grant never opens it, an unrecorded revoke
                # never closes it -- the call manager re-checks membership
                # and every live participant's consent before recording).
                try:
                    handler_name = (
                        "record_call_consent" if consented else "revoke_call_consent"
                    )
                    handler = getattr(voice, handler_name, None)
                    if callable(handler):
                        handler(connection.user_id, authoritative_channel_id)
                except Exception as e:
                    logger.warning(f"Voice consent update failed: {e}")
        except Exception as e:
            logger.warning(f"Voice state update failed: {e}")
            # M1: surface the failure instead of silently reporting success;
            # the client must be able to distinguish a failed update from an
            # accepted one.
            return None, None, int(GatewayCloseCode.UNKNOWN_ERROR)

        return None, None, None

    async def handle_voice_connect(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle voice connect opcode."""
        if not connection.is_authenticated:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        if not data:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        parsed_channel_id = _parse_channel_id(data.get("channel_id"))
        if parsed_channel_id is None:
            logger.warning(
                f"Invalid channel_id in voice connect: {data.get('channel_id')!r}"
            )
            return None, None, int(GatewayCloseCode.DECODE_ERROR)
        channel_id = parsed_channel_id

        try:
            if not connection.user_id:
                return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

            from src.core import voice
            from src.core.voice import signaling

            voice_state = voice.join_channel(connection.user_id, channel_id)
            signaling.create_voice_connection(connection.user_id, channel_id)

            await self._dispatch_voice_state_update(
                user_id=connection.user_id,
                channel_id_for_recipients=channel_id,
                event_channel_id=channel_id,
                voice_state=voice_state,
            )
        except Exception as e:
            logger.warning(f"Voice connect failed: {e}")
            # M1: report the failure via a close code so the client never
            # mistakes a failed join for a success (the previous bare
            # ``(None, None, None)`` swallow left a stale DB voice_state
            # claiming the user had joined).
            return None, None, int(GatewayCloseCode.UNKNOWN_ERROR)

        return None, None, None

    async def handle_voice_disconnect(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle voice disconnect opcode."""
        if not connection.is_authenticated:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        try:
            if not connection.user_id:
                return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

            from src.core import voice
            from src.core.voice import signaling

            # SECURITY (Agent 34 H2): the VOICE_DISCONNECT opcode previously
            # only removed the DB voice_states row and NEVER called the
            # signaling layer, leaking SFU rooms/peers/transports and minted
            # media tokens for the lifetime of the gateway socket. Tear down
            # the signaling connection (SFU leave + local state + token
            # revoke) as well; leave_channel below cleans voice_states.
            try:
                await signaling.disconnect_voice_async(connection.user_id)
            except Exception as e:
                logger.warning(
                    f"Signaling teardown failed for user {connection.user_id}: {e}"
                )

            # ``leave_channel`` returns a bool, not the departed
            # ``VoiceState``: reading ``channel_id`` off its result (the
            # old code) always yielded ``None``, so the leave frame below
            # never dispatched and peers kept showing the departed user
            # in the channel. Snapshot the membership being left BEFORE
            # deleting it and fan that out instead.
            try:
                prior_state = voice.get_voice_state(connection.user_id)
            except Exception as snapshot_error:
                logger.debug(f"Voice leave snapshot failed: {snapshot_error}")
                prior_state = None

            voice.leave_channel(connection.user_id)
            channel_id = getattr(prior_state, "channel_id", None)

            if channel_id:
                await self._dispatch_voice_state_update(
                    user_id=connection.user_id,
                    channel_id_for_recipients=channel_id,
                    event_channel_id=None,
                    voice_state=prior_state,
                )
        except Exception as e:
            logger.warning(f"Voice disconnect failed: {e}")
            return None, None, int(GatewayCloseCode.UNKNOWN_ERROR)

        return None, None, None

    async def handle_voice_sdp_offer(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle voice SDP offer opcode."""
        if not connection.is_authenticated:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        if not data:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        try:
            from src.core.voice import signaling

            offer = data.get("sdp")
            raw_channel_id = data.get("channel_id")
            if not offer:
                return None, None, int(GatewayCloseCode.DECODE_ERROR)

            if raw_channel_id is None or raw_channel_id == "":
                return None, None, int(GatewayCloseCode.DECODE_ERROR)

            # The channel id must be a canonical positive snowflake; a
            # malformed value is rejected here rather than surfacing as an
            # opaque signaling failure or being reinterpreted by int().
            parsed_channel_id = _parse_channel_id(raw_channel_id)
            if parsed_channel_id is None:
                return None, None, int(GatewayCloseCode.DECODE_ERROR)
            channel_id = parsed_channel_id

            if not connection.user_id:
                return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

            # SECURITY/correctness: the sync wrapper raises RuntimeError
            # whenever an event loop is already running (always the case in
            # this async handler), which silently dropped the answer frame.
            answer = await signaling.handle_sdp_offer_async(
                connection.user_id, channel_id, offer
            )

            # Respond with the dedicated VOICE_SDP_ANSWER opcode (23) and
            # the payload shape the client expects ({from_user_id, sdp}).
            # The answer is an SDPMessage dataclass holding an SDPType enum,
            # which plain json.dumps cannot serialize — build the payload
            # explicitly with the SDP as a plain string.
            # Snowflake ids exceed 2^53 — serialize as strings so JS clients
            # JSON.parse them losslessly (matches VOICE_SPEAKING and the
            # DISPATCH backstop; this reply bypasses _build_dispatch_payload
            # via gateway.py send_json).
            return (
                int(GatewayOpcode.VOICE_SDP_ANSWER),
                {
                    "from_user_id": str(connection.user_id),
                    "sdp": answer.sdp,
                    "type": getattr(answer.sdp_type, "value", "answer"),
                },
                None,
            )
        except Exception as e:
            logger.warning(f"Voice SDP offer failed: {e}")
            # M1: negative ack - a failed offer must never look like success.
            return None, None, int(GatewayCloseCode.UNKNOWN_ERROR)

        return None, None, None

    async def handle_voice_sdp_answer(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle voice SDP answer opcode."""
        if not connection.is_authenticated:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        if not data:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        try:
            answer = data.get("sdp")
            channel_id = data.get("channel_id")
            if not answer:
                return None, None, int(GatewayCloseCode.DECODE_ERROR)

            # SECURITY-correctness (audit: recorded but never delivered): the
            # client has always sent ``channel_id`` here and the server never
            # read it, so the answer's session was bound to nothing. Read and
            # validate it, then require it to match the channel the caller's
            # signaling connection is bound to (the same binding the ICE and
            # quality paths enforce).
            parsed_channel_id = _parse_channel_id(channel_id)
            if parsed_channel_id is None:
                return None, None, int(GatewayCloseCode.DECODE_ERROR)
            channel_id = parsed_channel_id

            if not connection.user_id:
                return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

            # SECURITY-correctness (audit: SFU/media path dead): apply the
            # client's answer to its SFU peer connection so the aiortc DTLS
            # handshake can actually complete and media can flow.
            from src.core.voice import signaling as signaling_module

            mgr = getattr(signaling_module, "_manager", None)
            if mgr is None:
                # Signaling is not configured in this deployment: there is no
                # media plane to apply an answer to.
                return None, None, None

            conn = mgr._connections.get(connection.user_id)
            if conn is None:
                # M1: an answer that matches no session must not look applied.
                logger.warning(
                    f"SDP answer with no signaling connection for user "
                    f"{connection.user_id}"
                )
                return None, None, int(GatewayCloseCode.UNKNOWN_ERROR)

            bound_channel = getattr(conn, "channel_id", None)
            if bound_channel is not None and int(bound_channel) != channel_id:
                logger.warning(
                    f"Channel mismatch on SDP answer for user "
                    f"{connection.user_id}: bound={bound_channel} offered={channel_id}"
                )
                return None, None, int(GatewayCloseCode.UNKNOWN_ERROR)

            room_id = getattr(conn, "sfu_room_id", None)
            peer_id = getattr(conn, "sfu_peer_id", None)
            if room_id and peer_id:
                sfu = mgr._get_sfu()
                await sfu.apply_remote_answer(room_id, peer_id, answer)
        except Exception as e:
            logger.warning(f"Voice SDP answer failed: {e}")
            return None, None, int(GatewayCloseCode.UNKNOWN_ERROR)

        return None, None, None

    async def handle_voice_ice_candidate(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle voice ICE candidate opcode."""
        if not connection.is_authenticated:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        if not data:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        try:
            from src.core.voice import signaling

            candidate = data.get("candidate")
            sdp_mid = data.get("sdp_mid")
            sdp_mline_index = data.get("sdp_mline_index")
            channel_id = data.get("channel_id")

            if not candidate:
                return None, None, int(GatewayCloseCode.DECODE_ERROR)

            if not channel_id:
                return None, None, int(GatewayCloseCode.DECODE_ERROR)

            if not connection.user_id:
                return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

            parsed_channel_id = _parse_channel_id(channel_id)
            if parsed_channel_id is None:
                return None, None, int(GatewayCloseCode.DECODE_ERROR)
            channel_id = parsed_channel_id

            # SECURITY-correctness (audit: trickle ICE never reached the media
            # plane): the async variant both records the candidate AND hands
            # it to the SFU peer connection, so a NAT'd client's reflexive /
            # relay candidate actually reaches the media plane.
            await signaling.handle_ice_candidate_async(
                connection.user_id, channel_id, candidate, sdp_mid, sdp_mline_index
            )
        except Exception as e:
            logger.warning(f"Voice ICE candidate failed: {e}")
            # M1: negative ack on failure.
            return None, None, int(GatewayCloseCode.UNKNOWN_ERROR)

        return None, None, None

    async def handle_voice_speaking(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle voice speaking opcode."""
        if not connection.is_authenticated:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        if not data:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        try:
            from src.core import voice

            channel_id = data.get("channel_id")
            if not channel_id:
                return None, None, int(GatewayCloseCode.DECODE_ERROR)

            # D8: the authoritative voice_state.channel_id is an int while the
            # client-supplied value arrives as a string; a raw comparison
            # always fails and speaking updates would never dispatch. Parse it
            # through the canonical gate before comparing.
            parsed_channel_id = _parse_channel_id(channel_id)
            if parsed_channel_id is None:
                return None, None, int(GatewayCloseCode.DECODE_ERROR)
            channel_id = parsed_channel_id

            if not connection.user_id:
                return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

            # SECURITY-correctness (audit: callbacks recorded but never
            # delivered): the client has always sent ``speaking``/``volume``
            # and the server read neither, so the peer speaking indicator could
            # never fire. Both are validated and clamped here -- the frame is
            # forwarded to other members, so unvalidated floats would be
            # rendered by their clients.
            speaking = bool(data.get("speaking", False))
            volume = _clamp_volume(data.get("volume", 0))

            state = voice.get_voice_state(connection.user_id)
            if state and state.channel_id == channel_id:
                # Speaking indicators are keepalive traffic for the media
                # plane: refresh the signaling idle clock so the stale
                # sweeper does not disconnect quiet-but-active calls.
                try:
                    from src.core.voice import signaling

                    signaling.record_activity(connection.user_id)
                except Exception as activity_error:
                    logger.debug(f"voice activity record failed: {activity_error}")

                # The state event and the speaking indicator target the SAME
                # channel members. Resolving that audience is O(members) - one
                # get_channel visibility check per member - and each helper
                # used to resolve it independently, so a single speaking frame
                # paid ~2N checks plus two server-id lookups. Resolve it once
                # here and share it. The audience still passes through the same
                # visibility filter keyed by (user, channel, server), so it
                # cannot be widened to another channel; the sender is removed
                # only for the speaking indicator. An unresolvable channel
                # yields no audience (fail closed) for both dispatches.
                server_id = await self._resolve_voice_server_id(
                    channel_id, connection.user_id
                )
                visible_user_ids = (
                    await run_in_threadpool(
                        self._get_typing_recipient_ids,
                        connection.user_id,
                        channel_id,
                        server_id,
                        True,
                    )
                    if server_id
                    else []
                )
                await self._dispatch_voice_state_update(
                    user_id=connection.user_id,
                    channel_id_for_recipients=channel_id,
                    event_channel_id=channel_id,
                    voice_state=state,
                    server_id=server_id,
                    recipient_ids=visible_user_ids,
                )
                await self._dispatch_voice_speaking(
                    user_id=connection.user_id,
                    channel_id=channel_id,
                    speaking=speaking,
                    volume=volume,
                    server_id=server_id,
                    recipient_ids=[
                        uid for uid in visible_user_ids if uid != connection.user_id
                    ],
                )
        except Exception as e:
            logger.warning(f"Voice speaking failed: {e}")
            return None, None, int(GatewayCloseCode.UNKNOWN_ERROR)

        return None, None, None

    async def handle_voice_quality(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle voice quality opcode."""
        if not connection.is_authenticated:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        if not data:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        try:
            from src.core.voice import signaling

            quality = data.get("quality")
            channel_id = data.get("channel_id")
            if not channel_id:
                return None, None, int(GatewayCloseCode.DECODE_ERROR)

            if not connection.user_id:
                return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

            # Forward the client-reported quality to the signaling manager.
            # ``update_quality_hint`` is keyed by (channel_id, peer_id) and
            # records the metrics into the shared quality_data store used by
            # the BandwidthEstimator and get_connection_quality().
            signaling.update_quality_hint(
                channel_id, connection.user_id, quality_level=quality
            )
        except Exception as e:
            logger.warning(f"Voice quality failed: {e}")
            return None, None, int(GatewayCloseCode.UNKNOWN_ERROR)

        return None, None, None

    async def _resolve_voice_server_id(
        self, channel_id: int, user_id: int
    ) -> Optional[int]:
        """Resolve a voice channel's server id off-loop; fail closed on error."""
        if not self._servers:
            return None
        try:
            channel = await run_in_threadpool(
                self._servers.get_channel, channel_id, user_id
            )
            if channel:
                return getattr(channel, "server_id", None)
        except Exception as channel_error:
            logger.debug(f"voice channel server lookup failed: {channel_error}")
        return None

    async def _dispatch_voice_speaking(
        self,
        user_id: int,
        channel_id: int,
        speaking: bool,
        volume: float,
        server_id: Any = _UNRESOLVED,
        recipient_ids: Any = _UNRESOLVED,
    ) -> None:
        """Relay a speaking indicator to the channel's other members.

        Recipients are resolved through the servers module (same visibility
        filter as the voice-state fan-out), so a non-member never receives the
        frame. The sender is excluded: its own indicator is driven locally by
        its audio analysis. The speaking hot path precomputes ``server_id`` and
        ``recipient_ids`` once per frame and passes them to both dispatches;
        callers that don't supply them keep the original resolution path.
        """
        try:
            from src.api.websocket import get_dispatcher, is_setup as ws_is_setup

            if not ws_is_setup():
                return

            if server_id is _UNRESOLVED:
                server_id = await self._resolve_voice_server_id(channel_id, user_id)
            if not server_id:
                return

            if recipient_ids is _UNRESOLVED:
                target_user_ids = await run_in_threadpool(
                    self._get_typing_recipient_ids,
                    user_id,
                    channel_id,
                    server_id,
                    False,
                )
            else:
                target_user_ids = recipient_ids
            if not target_user_ids:
                return

            await get_dispatcher().dispatch_raw_to_users(
                target_user_ids,
                GatewayOpcode.VOICE_SPEAKING,
                {
                    "user_id": str(user_id),
                    "channel_id": str(channel_id),
                    "speaking": speaking,
                    "volume": volume,
                },
            )
        except Exception as e:
            logger.warning(f"Failed to dispatch voice speaking: {e}")

    async def _dispatch_voice_state_update(
        self,
        user_id: int,
        channel_id_for_recipients: int,
        event_channel_id: Optional[int],
        voice_state: Any,
        server_id: Any = _UNRESOLVED,
        recipient_ids: Any = _UNRESOLVED,
    ) -> None:
        """Dispatch voice state update to channel members.

        The speaking hot path precomputes ``server_id`` and ``recipient_ids``
        once per frame and forwards them here and to the speaking dispatch, so
        the O(members) visibility walk runs once instead of twice. Callers that
        omit them keep the original resolution path.
        """
        try:
            from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
            from src.core.events import payloads

            if not ws_is_setup():
                return

            dispatcher = get_dispatcher()

            if server_id is _UNRESOLVED:
                server_id = await self._resolve_voice_server_id(
                    channel_id_for_recipients, user_id
                )

            event = payloads.create_voice_state_update(
                user_id=user_id,
                channel_id=event_channel_id,
                server_id=server_id,
                self_mute=voice_state.self_mute,
                self_deaf=voice_state.self_deaf,
                mute=getattr(voice_state, "server_mute", False),
                deaf=getattr(voice_state, "server_deaf", False),
                session_id=None,
            )
            # SECURITY: a disconnect leaves ``event_channel_id`` None so the
            # wire payload keeps the client's "left channel" (null channel id)
            # convention, but the frame is still fanned out to the departed
            # channel's viewers. Without an authoritative channel id on the
            # Event, the dispatcher's LIVE gate derives ``(server_id, None)``
            # and re-checks only guild membership: a viewer who lost
            # ``channels.view`` while staying in the guild still received the
            # private voice-channel frame on an open socket. Stamp the recipient
            # channel on the Event so the choke point re-checks channel access.
            if event.channel_id is None and channel_id_for_recipients is not None:
                event.channel_id = channel_id_for_recipients

            target_user_ids: List[int] = []
            if server_id:
                if recipient_ids is _UNRESOLVED:
                    target_user_ids = await run_in_threadpool(
                        self._get_typing_recipient_ids,
                        user_id,
                        channel_id_for_recipients,
                        server_id,
                        True,
                    )
                else:
                    target_user_ids = recipient_ids

            if target_user_ids:
                await dispatcher.dispatch_event(event, target_user_ids)
        except Exception as e:
            logger.warning(f"Failed to dispatch voice state update: {e}")

    def _get_typing_recipient_ids(
        self, user_id: int, channel_id: int, server_id: int, include_self: bool = False
    ) -> List[int]:
        """Return channel viewers, minus anyone blocked with the actor.

        The two-way block gate is applied here, on the single audience shared
        by the voice-state and speaking dispatches, so neither frame can reach
        a blocked participant merely for sharing the voice channel.

        The viewer set itself is memoized sender-agnostically (see
        ``_voice_audience_cache``): the full set of members who may view the
        channel is cached per (servers module, server, channel), and the
        current sender is removed here at read time when ``include_self`` is
        false. The block filter below also runs per read, so a block created
        after the cache warmed still withholds immediately.
        """
        if not self._servers:
            return []

        # The servers module object itself is part of the key (held in the
        # key tuple, so its identity cannot be recycled while the entry is
        # warm): one authority's viewer set must never be served for another.
        cache_key = (self._servers, server_id, channel_id)
        viewers = _voice_audience_cache.get(cache_key)
        if viewers is None:
            member_user_ids = self._servers.get_member_user_ids(
                server_id, exclude_user_id=None
            )

            # SECURITY: ``get_member_user_ids`` is the raw
            # ``srv_members.user_id`` projection with no type filtering, and
            # downstream gates coerce with ``int()``. A malformed-but-coercible
            # value ("05"->5, True->1, 5.9->5) must never enter the cached
            # audience, or a warm read would launder it into a principal that
            # never proved view rights. ``type()`` also rejects bool; genuine
            # int ids pass verbatim. Filter ONCE, before either resolver: the
            # bulk resolver below int()-coerces its inputs, so it must never
            # see a malformed id in the first place.
            # (Parity with the typing audience in ``presence.py``.)
            genuine_member_ids = [
                member_user_id
                for member_user_id in member_user_ids or []
                if type(member_user_id) is int
            ]

            # PERF: resolving ``channels.view`` with one ``get_channel`` call
            # per member re-reads the channel row, the membership and the
            # permission snapshot for every member on every cold audience. The
            # servers manager exposes a set-based resolver that answers the
            # exact same per-member verdict with a fixed number of queries
            # (see ``ServerManager.get_channel_view_user_ids``). Use it when
            # available; keep the per-member walk for doubles/older
            # deployments that do not implement it, and fall back to it when
            # the bulk read raises or returns a non-collection (a mock's
            # auto-created callable must not be trusted as an empty verdict).
            viewers = None
            bulk_resolver = getattr(self._servers, "get_channel_view_user_ids", None)
            if callable(bulk_resolver):
                try:
                    resolved = bulk_resolver(
                        list(genuine_member_ids), int(server_id), int(channel_id)
                    )
                    # Only a real collection is a verdict. Admit genuine int
                    # ids only: ``True`` compares equal to member 1 and would
                    # otherwise launder a non-principal into the warm cache.
                    if isinstance(resolved, (set, frozenset, list, tuple)):
                        allowed = {uid for uid in resolved if type(uid) is int}
                        viewers = [uid for uid in genuine_member_ids if uid in allowed]
                except Exception as bulk_error:
                    logger.debug(
                        f"voice audience bulk visibility check failed: {bulk_error}"
                    )
                    viewers = None
            if viewers is None:
                viewers = []
                for member_user_id in genuine_member_ids:
                    try:
                        if self._servers.get_channel(channel_id, member_user_id):
                            viewers.append(member_user_id)
                    except Exception as member_error:
                        logger.debug(
                            f"voice state visibility check failed: {member_error}"
                        )
                        continue

            _voice_audience_cache.put(cache_key, viewers)

        visible_user_ids = (
            viewers if include_self else [uid for uid in viewers if uid != user_id]
        )

        return _exclude_blocked_voice_recipients(user_id, visible_user_ids)
