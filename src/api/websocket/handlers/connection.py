"""
Connection handlers - Handle connection-related opcodes (heartbeat, identify, resume).
"""

import asyncio
from collections import OrderedDict
from typing import Optional, Dict, Any, Tuple, TYPE_CHECKING

import utils.logger as logger
from starlette.concurrency import run_in_threadpool

from src.api.websocket.boundaries import (
    bounded_resume_sequence,
    validate_properties,
    validate_session_id,
    validate_ticket,
)
from src.api.websocket.opcodes import GatewayOpcode, GatewayCloseCode
from src.api.websocket.connection import Connection, ConnectionState
from src.api.websocket.compression import compression_enabled
from src.api.websocket.session import SessionManager
from src.api.websocket.intents import DEFAULT_INTENTS, has_privileged_intents
from src.core.auth.models import TokenInfo

if TYPE_CHECKING:
    from src.core.auth.manager import AuthManager
    from src.core.presence.manager import PresenceManager
    from src.core.servers.manager import ServerManager


_MISSING = object()


class _StatusMemo:
    """Bounded, per-IDENTIFY memo of ``presence.get_status(user_id)`` reads.

    A single IDENTIFY resolves status twice: once for the READY payload's
    ``user.presence.status`` and once to decide the online-transition dispatch.
    ``get_status`` is an uncached raw SQL read, so a reconnect burst issues the
    identical query twice per connection.

    The memo is instantiated per IDENTIFY and never stored on the handler or
    module: one user's status can never be observed by a different connection,
    user or worker (no cross-user leak, multi-node safe). It is keyed by user
    id, fixed-size with LRU eviction, and only memoises a presence *read* --
    never a token, permission or intent decision -- so authz is unchanged.
    """

    __slots__ = ("_max_entries", "_entries")

    def __init__(self, max_entries: int = 8) -> None:
        self._max_entries = max(1, int(max_entries))
        self._entries: "OrderedDict[int, Any]" = OrderedDict()

    def get(self, user_id: int) -> Any:
        return self._entries.get(user_id, _MISSING)

    def put(self, user_id: int, status: Any) -> None:
        self._entries[user_id] = status
        self._entries.move_to_end(user_id)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)


class ConnectionHandler:
    """Handles connection-related opcodes."""

    def __init__(
        self,
        session_manager: SessionManager,
        auth_module: Optional["AuthManager"] = None,
        presence_module: Optional["PresenceManager"] = None,
        servers_module: Optional["ServerManager"] = None,
    ):
        """
        Initialize the connection handler.

        Args:
            session_manager: Session manager instance
            auth_module: Auth module for token verification
            presence_module: Presence module for status updates
            servers_module: Servers module used to resolve guilds for the
                READY payload. Injected so the handler never has to reach
                into the process-global ``src.api`` state.
        """
        self._session_manager = session_manager
        self._auth: Optional["AuthManager"] = auth_module
        self._presence: Optional["PresenceManager"] = presence_module
        self._servers: Optional["ServerManager"] = servers_module

    async def handle_heartbeat(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle heartbeat opcode.

        Only the RECEIPT is recorded here. The ACK timestamp is recorded by
        the sender *after* the HEARTBEAT_ACK frame is actually written (see
        ``gateway`` / ``GatewayDispatcher.send_heartbeat_ack``), so
        ``latency_ms`` measures a real receive->send interval instead of the
        near-zero gap between two back-to-back calls (Agent 38 F7).
        """
        connection.record_heartbeat()

        # Refresh the cross-worker connection lease. A worker that dies
        # without publishing an offline/disconnect event stops refreshing
        # it, so sibling workers prune its ghost member from the global
        # registry instead of leaving the user permanently online.
        if connection.is_authenticated and connection.user_id:
            try:
                self._session_manager._valkey_refresh_connection_lease(
                    connection.user_id, connection.connection_id
                )
            except Exception as e:
                logger.debug(f"Heartbeat connection lease refresh failed: {e}")

        # CORRECTNESS FIX: keep last_seen fresh while the user is connected.
        # Without this, last_seen stays frozen at the moment they connected
        # (or went offline), so "last seen" reported stale data for active
        # users.
        if self._presence and connection.is_authenticated and connection.user_id:
            try:
                await run_in_threadpool(
                    self._presence.update_last_seen, connection.user_id
                )
            except Exception as e:
                logger.debug(f"Heartbeat last_seen update failed: {e}")

        return int(GatewayOpcode.HEARTBEAT_ACK), None, None

    @staticmethod
    def _is_fresh_unauthenticated(connection: Connection) -> bool:
        """True only for a socket that has never been bound to an identity.

        IDENTIFY/RESUME are valid solely on a fresh socket. A
        ``state == READY`` check is insufficient: ``resume_session``
        downgrades a superseded socket to DISCONNECTED without closing
        its websocket or clearing ``user_id``/``session_id``/sequence,
        and the gateway message loop only re-checks state before
        ``receive()`` -- a frame queued on that dead socket is dispatched
        while it is bound but no longer READY, so a READY-only guard let
        it resurrect a new session or hijack another live one. The same
        applies to a DISCONNECTING socket racing the heartbeat monitor's
        close. Require a pre-auth state AND no identity bound.
        """
        return (
            connection.state in (ConnectionState.CONNECTING, ConnectionState.CONNECTED)
            and getattr(connection, "user_id", None) is None
            and getattr(connection, "session_id", None) is None
        )

    @staticmethod
    def _clear_own_auth_session_binding(
        connection: Connection, attempt_auth_session_id: Any
    ) -> None:
        """Clear this attempt's auth binding, never a concurrent winner's.

        Identity being unset is not enough: a concurrent attempt may have
        bound only ``auth_session_id`` (its ``_verify_token`` ran) without
        identifying yet, so also require the current value to still be the
        one this attempt verified.
        """
        if (
            getattr(connection, "user_id", None) is None
            and getattr(connection, "session_id", None) is None
            and getattr(connection, "auth_session_id", None) == attempt_auth_session_id
        ):
            connection.auth_session_id = None

    @staticmethod
    def _attempt_binding_is_current(
        connection: Connection, attempt_auth_session_id: Any
    ) -> bool:
        """Whether the live auth binding is still this attempt's own.

        ``_verify_token`` binds ``auth_session_id`` only into an unset
        slot, so a concurrent winner that bound only its auth session
        during this attempt's verify leaves the winner's value in place.
        Proceeding would then bind this attempt's identity/session to
        the winner's login (``create_session``/``resume_session`` read
        ``connection.auth_session_id`` back), and RESUME's eligibility
        check would adjudicate this attempt against the winner's
        binding. Two ``None`` values match (bot tokens); a present value
        on exactly one side does not. Present values compare by string
        form, mirroring ``_auth_session_binding_matches``.
        """
        current = getattr(connection, "auth_session_id", None)
        if current is None or attempt_auth_session_id is None:
            return current is None and attempt_auth_session_id is None
        return str(current) == str(attempt_auth_session_id)

    async def handle_identify(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle identify opcode."""
        if not self._is_fresh_unauthenticated(connection):
            return None, None, int(GatewayCloseCode.ALREADY_AUTHENTICATED)

        # ``d`` must be a JSON object. The receive loop only guarantees the
        # frame envelope is an object; a truthy scalar/list payload (e.g.
        # ``"d": [1, 2]``) would otherwise reach ``data.get`` below and raise
        # AttributeError, tearing the socket down as an internal error instead
        # of the documented 4002 DECODE_ERROR for an invalid IDENTIFY payload.
        if not isinstance(data, dict) or not data:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        token = data.get("token")
        try:
            token = validate_ticket(token, "token")
        except ValueError:
            return None, None, int(GatewayCloseCode.AUTHENTICATION_FAILED)

        intents = data.get("intents", DEFAULT_INTENTS)
        if not self._validate_intents(intents):
            return None, None, int(GatewayCloseCode.INVALID_INTENTS)

        # Privileged intents (GUILD_MEMBERS / GUILD_PRESENCES / MESSAGE_CONTENT)
        # require out-of-band approval this gateway has not granted to the
        # connecting client. Accepting them would let any identified socket
        # widen its own event delivery to privileged member/presence events
        # simply by setting those bits. Fail closed with the documented
        # DISALLOWED_INTENTS code, before a session is created that a later
        # RESUME could use to regain the mask.
        if has_privileged_intents(intents):
            logger.warning("Rejecting IDENTIFY with unapproved privileged intents")
            return None, None, int(GatewayCloseCode.DISALLOWED_INTENTS)

        try:
            properties = validate_properties(data.get("properties", {}))
        except ValueError as exc:
            logger.warning(f"Rejecting identify with invalid properties: {exc}")
            return None, None, int(GatewayCloseCode.DECODE_ERROR)
        connection.properties = properties

        # Token IP/UA binding must use the *transport* User-Agent, never a
        # client-supplied IDENTIFY property. ``properties.browser`` (and its
        # ``$browser`` alias) is telemetry only: when token_binding is enabled,
        # trusting it would let a holder of a stolen token echo the victim's UA
        # and defeat UA binding. Mirror handle_resume(), which already reads the
        # trusted HTTP header; a missing header yields no binding context
        # (the verifier fails closed when binding is required).
        headers = getattr(connection.websocket, "headers", None)
        user_agent = headers.get("User-Agent") if headers is not None else None

        # Capture the verified TokenInfo so the READY payload can reuse its
        # already-resolved username instead of re-reading the user row. The
        # credential is verified exactly once (ticket stays single-use) and
        # the captured verdict is the authoritative one for this socket.
        verified_token_info: dict = {}
        user_id = await self._verify_token(
            token,
            ip_address=connection.websocket.client.host
            if connection.websocket.client
            else None,
            user_agent=user_agent,
            is_selftest=connection.is_selftest,
            bind_connection=connection,
            token_info_out=verified_token_info,
        )
        if user_id is None:
            return None, None, int(GatewayCloseCode.AUTHENTICATION_FAILED)
        # Snapshot this attempt's verified auth session from the token
        # verdict, not the connection: if a concurrent attempt bound only
        # ``auth_session_id`` during the verify, ``_verify_token`` leaves
        # the winner's value in place, and reading it back here would make
        # a later failure-path clear treat the winner's binding as this
        # attempt's own and strip it.
        _verified = verified_token_info.get("value")
        attempt_auth_session_id = (
            getattr(_verified, "session_id", None)
            if _verified is not None
            else getattr(connection, "auth_session_id", None)
        )

        # Re-check freshness at the binding point: the entry check ran
        # before the awaited verify, and the socket may have been bound
        # by a concurrent dispatch or closed by the heartbeat monitor
        # during that window. Binding now would overwrite the concurrent
        # identity (two sessions, one socket) or resurrect a dead socket
        # to READY. A live ``auth_session_id`` that is not this attempt's
        # own snapshot means a concurrent attempt bound only its auth
        # session during the verify: ``create_session`` would record
        # THAT login on this attempt's gateway session, so refuse here
        # and leave the winner's binding untouched (the conditional
        # clear below is a no-op in that case).
        if not self._is_fresh_unauthenticated(connection) or (
            not self._attempt_binding_is_current(connection, attempt_auth_session_id)
        ):
            self._clear_own_auth_session_binding(connection, attempt_auth_session_id)
            return None, None, int(GatewayCloseCode.ALREADY_AUTHENTICATED)

        # Enforce the per-user connection cap before creating a session. A
        # user flooding new IDENTIFY frames from additional tabs must be
        # rejected with RATE_LIMITED instead of silently exceeding the limit.
        if not self._session_manager.can_user_connect(user_id):
            logger.warning(
                f"User {user_id} exceeded max connections; identify rejected"
            )
            # Do not leave this attempt's just-verified binding recorded
            # on an unauthenticated socket: a later single-session
            # revoke must only match sockets that actually authenticated.
            self._clear_own_auth_session_binding(connection, attempt_auth_session_id)
            return None, None, int(GatewayCloseCode.RATE_LIMITED)

        # Re-validate freshness after the cap check: it ran between the
        # post-verify re-check above and the bind. An auth-only rebind in
        # that window stays tolerated (create_session records this
        # attempt's snapshot over it), but a full concurrent bind
        # (identity/session set) or a disconnect must refuse here --
        # create_session would otherwise set_identified over the
        # winner's identity, orphaning its session, or resurrect a
        # dead socket to READY. The conditional clear is a no-op once
        # a winner's identity is set, leaving its binding untouched.
        if not self._is_fresh_unauthenticated(connection):
            self._clear_own_auth_session_binding(connection, attempt_auth_session_id)
            return None, None, int(GatewayCloseCode.ALREADY_AUTHENTICATED)

        compress = data.get("compress", False)
        # The client's ``compress`` flag is a preference; the operator's
        # ``websocket.compression_enabled`` is the CPU/memory policy. Honouring
        # it here is what makes the documented switch real: without the gate a
        # deployment that disabled compression still paid a zlib context per
        # socket and a deflate per recipient frame on every fan-out.
        if compress and compression_enabled():
            connection.enable_compression()
        elif compress:
            logger.debug(
                "Client requested gateway compression but "
                "websocket.compression_enabled is false; sending plain frames"
            )

        # Record this attempt's verified snapshot as the gateway session's
        # originating login, not whatever is live on the connection when
        # create_session runs: the check above proved them equal at that
        # instant, but the cap check just consumed is not part of the
        # binding verdict, and a concurrent winner binding only its auth
        # session in between must not be recorded as this session's origin.
        session = self._session_manager.create_session(
            connection, user_id, intents, auth_session_id=attempt_auth_session_id
        )
        if session is None:
            # The birth origin lost its shared CAS (or the shared tier
            # refused it): never identify this socket on a session whose
            # authoritative record is not ours. Clear only this attempt's
            # own auth binding, exactly as the other failure paths do.
            self._clear_own_auth_session_binding(connection, attempt_auth_session_id)
            return None, None, int(GatewayCloseCode.UNKNOWN_ERROR)

        # One bounded, per-IDENTIFY status memo shared by READY enrichment and
        # the online-transition dispatch. Fresh per call: no cross-user/worker
        # sharing, so a status read cannot leak between connections.
        status_memo = _StatusMemo()
        ready_data = await self._build_ready_payload(
            user_id,
            session.session_id,
            status_memo=status_memo,
            token_info=verified_token_info.get("value"),
        )

        logger.info(f"User {user_id} identified with session {session.session_id}")

        # Dispatch online presence to friends
        await self._dispatch_online_presence(user_id, status_memo=status_memo)

        ready_payload = {
            "op": int(GatewayOpcode.DISPATCH),
            "t": "READY",
            "s": connection.increment_sequence(),
            "d": ready_data,
        }
        # Persist the initial gateway sequence and replay frame before this
        # worker can be replaced. Without this, a sibling worker could hydrate
        # sequence 0 while the client has already acknowledged READY at 1.
        self._session_manager.record_event(session.session_id, ready_payload)

        return (
            int(GatewayOpcode.DISPATCH),
            {
                "t": ready_payload["t"],
                "s": ready_payload["s"],
                "d": ready_payload["d"],
            },
            None,
        )

    async def handle_resume(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle resume opcode."""
        # Mirror handle_identify(): RESUME is only valid on a fresh,
        # unauthenticated socket. An already-bound connection resuming a
        # different session would disconnect that session's live socket,
        # rebind this connection to the other session (and overwrite its
        # auth-session binding during token verification) without ever
        # closing its own session -- two sessions claiming one socket.
        # "Bound" is wider than READY (see _is_fresh_unauthenticated):
        # a superseded socket downgraded to DISCONNECTED still carries
        # its identity. Refuse before any ticket is consumed.
        if not self._is_fresh_unauthenticated(connection):
            return None, None, int(GatewayCloseCode.ALREADY_AUTHENTICATED)

        if data is None:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        token = data.get("token")
        session_id = data.get("session_id")
        raw_seq = data.get("seq", 0)

        try:
            token = validate_ticket(token, "token")
            session_id = validate_session_id(session_id)
            seq = bounded_resume_sequence(raw_seq)
        except ValueError:
            return int(GatewayOpcode.INVALID_SESSION), {"d": False}, None

        # Pass the peer IP/User-Agent just like IDENTIFY does. Without an
        # ip_address the configured ``security.token_verify_rate_limit`` is
        # skipped entirely (``verify_token`` only checks it when ip_address is
        # present), so an unauthenticated socket could flood well-formed
        # ``wst.{id}.{secret}`` tickets at RESUME and force an uncached DB
        # lookup + hash verification per frame. Supplying the binding context
        # also keeps IP/UA-bound sessions resumable instead of always failing
        # the "binding required" check inside _verify_session_token.
        client = getattr(connection.websocket, "client", None)
        ip_address = getattr(client, "host", None) if client else None
        headers = getattr(connection.websocket, "headers", None)
        user_agent = headers.get("User-Agent") if headers is not None else None
        verified_token_info: dict = {}
        user_id = await self._verify_token(
            token,
            ip_address=ip_address,
            user_agent=user_agent,
            is_selftest=connection.is_selftest,
            bind_connection=connection,
            token_info_out=verified_token_info,
        )
        if user_id is None:
            return int(GatewayOpcode.INVALID_SESSION), {"d": False}, None
        # Snapshot this attempt's verified auth session from the token
        # verdict, not the connection (mirrors IDENTIFY): if a concurrent
        # attempt bound only ``auth_session_id`` during the verify,
        # ``_verify_token`` leaves the winner's value in place, and reading
        # it back here would make the failure-path clears below treat the
        # winner's binding as this attempt's own and strip it.
        _verified = verified_token_info.get("value")
        attempt_auth_session_id = (
            getattr(_verified, "session_id", None)
            if _verified is not None
            else getattr(connection, "auth_session_id", None)
        )

        # Re-check freshness at the binding point (mirrors IDENTIFY):
        # the entry check ran before the awaited verify, and the socket
        # may have been bound concurrently or closed during that window.
        # Resuming now would hijack the target session and rebind a
        # socket that is no longer fresh -- or resurrect a dead one.
        # A live ``auth_session_id`` that is not this attempt's snapshot
        # is a concurrent winner's auth-only bind: adjudicating (and
        # resuming) against it would lend this attempt the winner's
        # login, so refuse and leave the winner's binding untouched.
        if not self._is_fresh_unauthenticated(connection) or (
            not self._attempt_binding_is_current(connection, attempt_auth_session_id)
        ):
            self._clear_own_auth_session_binding(connection, attempt_auth_session_id)
            return None, None, int(GatewayCloseCode.ALREADY_AUTHENTICATED)

        # The verified token's auth-session binding must match the login
        # that created this gateway session. Same user under a different
        # auth session (e.g. the originating device was revoked) is
        # refused; the client falls back to a fresh IDENTIFY on
        # INVALID_SESSION. Adjudicate against this attempt's snapshot,
        # not the live connection value (now known equal, but the
        # snapshot is the authoritative verdict for this attempt).
        if not self._session_manager.can_resume_session(
            session_id, user_id, auth_session_id=attempt_auth_session_id
        ):
            # INVALID_SESSION does not close the socket, so do not leave
            # the just-verified binding recorded on this still-
            # unauthenticated connection: a later single-session revoke
            # must only ever match sockets that actually authenticated.
            # Clear only this attempt's own binding (mirrors the post-verify
            # re-check above): if the socket was bound concurrently during
            # the checks -- including a winner that bound only
            # ``auth_session_id`` so far -- nulling it would strip the
            # winning attempt's binding and break revoke matching for it.
            self._clear_own_auth_session_binding(connection, attempt_auth_session_id)
            return int(GatewayOpcode.INVALID_SESSION), {"d": False}, None

        # Re-validate freshness after the eligibility check (mirrors
        # IDENTIFY's post-cap-check re-check): it ran between the
        # post-verify re-check and resume_session. An auth-only rebind
        # in that window stays tolerated (resume_session records this
        # attempt's snapshot over it), but a full concurrent bind or a
        # disconnect must refuse here -- resume_session would otherwise
        # set_identified over the winner's identity or resurrect a dead
        # socket. The conditional clear is a no-op once a winner's
        # identity is set, leaving its binding untouched.
        if not self._is_fresh_unauthenticated(connection):
            self._clear_own_auth_session_binding(connection, attempt_auth_session_id)
            return None, None, int(GatewayCloseCode.ALREADY_AUTHENTICATED)

        # Hand resume_session this attempt's snapshot (mirrors
        # can_resume_session above): its defense-in-depth origin check
        # and unbound-session heal must adjudicate against the verified
        # verdict, not the connection's live value, which a concurrent
        # winner could have rebound between the checks and this call.
        session = self._session_manager.resume_session(
            connection, session_id, seq, auth_session_id=attempt_auth_session_id
        )
        if not session:
            # Same guard as the can_resume failure above: only clear this
            # attempt's own binding, never a concurrent winner's.
            self._clear_own_auth_session_binding(connection, attempt_auth_session_id)
            return int(GatewayOpcode.INVALID_SESSION), {"d": False}, None

        logger.info(f"User {user_id} resumed session {session_id}")

        return (
            int(GatewayOpcode.DISPATCH),
            {
                "t": "RESUMED",
                "s": connection.sequence,
                "d": {},
            },
            None,
        )

    def _validate_intents(self, intents: int) -> bool:
        """Validate intents value."""
        from src.api.websocket.intents import validate_intents

        return validate_intents(intents)

    async def _read_presence_status(self, memo: _StatusMemo, user_id: int) -> Any:
        """Read status, hitting the DB at most once per IDENTIFY.

        Exceptions propagate to each caller's existing ``try`` block so
        the documented per-path fallbacks remain unchanged.
        """
        cached = memo.get(user_id)
        if cached is not _MISSING:
            return cached
        presence = self._presence
        if presence is None:
            raise RuntimeError("presence module unavailable")
        status = await run_in_threadpool(presence.get_status, user_id)
        memo.put(user_id, status)
        return status

    async def _verify_token(
        self,
        token: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        is_selftest: bool = False,
        bind_connection: Optional["Connection"] = None,
        token_info_out: Optional[dict] = None,
    ) -> Optional[int]:
        """Verify a token and return the gateway principal it binds to.

        A bot token's ``user_id`` is its OWNER (``_verify_bot_token`` stores the
        bot's own account in ``account_id`` and the owner in ``user_id``), while
        the REST layer rejects bot credentials on every owner-scoped surface
        (``require_user_token``). Binding a gateway socket to ``user_id`` would
        therefore give a bot the owner's entire real-time audience: READY
        guilds, friend presence, private DMs and any per-event fan-out keyed on
        the owner id. Rebind bot credentials to the bot's own account so the
        socket only receives bot-scoped events; legitimate bot connections keep
        working and human session tickets are unchanged.

        On success also records the verified ``TokenInfo.session_id`` (the auth
        session id) on ``bind_connection`` when one is supplied. Both access
        tokens and WS tickets carry the same stable ``auth_sessions.id`` there;
        bot tokens carry ``None``. This is what lets a single-session revoke
        close only the sockets bound to that auth session. The return value is
        unchanged so existing callers/mocks that only consume the principal id
        keep working.
        """
        if not self._auth:
            return None

        try:
            token_info: TokenInfo = await run_in_threadpool(
                self._auth.verify_token,
                token,
                ip_address,
                user_agent,
                is_selftest=is_selftest,
            )
        except Exception:
            return None

        # Mirror the composed HTTP path's account-state gate (get_current_user):
        # verify_token can return a still-valid TokenInfo for an account that a
        # failed-login lockout marked account_locked=1 -- that lockout does not
        # revoke sessions -- so the gateway must not bind that principal. A bot
        # verdict carries its owner's state at verification time and defaults
        # to active here, so legitimate bots are unchanged. Fail closed on a
        # missing or unknown deletion state.
        if bool(getattr(token_info, "account_locked", False)):
            return None
        if str(
            getattr(token_info, "deletion_status", "active") or "active"
        ).lower() not in ("active", "none", ""):
            return None

        # Hand the verified verdict back so downstream payload building can
        # reuse fields (e.g. username) already resolved from the user row
        # during verification. NEVER re-verify: WS tickets are single-use, so
        # a second verify would reject a legitimate IDENTIFY.
        if token_info_out is not None:
            token_info_out["value"] = token_info

        # Resolve the gateway principal FIRST, including every fail-closed
        # bot check, and bind only after all of them pass. ``session_id``
        # is Optional (bot tokens carry None); read it defensively so an
        # unexpected/partial token-info shape cannot raise an unhandled
        # AttributeError out of the IDENTIFY/RESUME auth path and tear the
        # socket open. A missing session id simply means "no session
        # binding", matching the documented bot-token behaviour. Binding
        # before the bot checks used to record an auth-session id on a
        # connection whose verification ultimately FAILED (and, on
        # RESUME, whose socket stays open after INVALID_SESSION).
        if getattr(token_info, "token_type", "user") == "bot":
            bot_id_raw = getattr(token_info, "account_id", None)
            # Fail closed: a bot verdict without a distinct bot account must
            # never fall back to the owner's user_id.
            if bot_id_raw is None:
                return None
            try:
                bot_id = int(bot_id_raw)
            except (TypeError, ValueError):
                return None
            if bot_id <= 0 or bot_id == token_info.user_id:
                return None
            principal_id = bot_id
        else:
            principal_id = token_info.user_id

        if bind_connection is not None:
            # Re-check freshness at the binding point: the entry check ran
            # before the awaited verify, so the socket may have been bound
            # concurrently (identity set) or closed (dead state) during that
            # window. Binding unconditionally would overwrite the concurrent
            # identity's auth-session id -- a later single-session revoke
            # would then fail to match that socket (or match on the wrong
            # login) -- or record this attempt's binding on a dead socket.
            # The handlers' post-verify re-check refuses the bind with
            # ALREADY_AUTHENTICATED; here we simply must not clobber.
            # A missing ``state`` (bare test doubles) counts as fresh.
            # ``auth_session_id`` must also still be unset: a concurrent
            # attempt may have bound only its auth session (its own verify
            # finished) without identifying yet, so identity being unset
            # does not mean this attempt owns the binding slot -- writing
            # here would overwrite the winner's auth session (or, for a
            # bot token carrying ``None``, clear it outright).
            bind_state = getattr(bind_connection, "state", None)
            still_fresh = (
                getattr(bind_connection, "user_id", None) is None
                and getattr(bind_connection, "session_id", None) is None
                and getattr(bind_connection, "auth_session_id", None) is None
                and (
                    bind_state is None
                    or bind_state
                    in (ConnectionState.CONNECTING, ConnectionState.CONNECTED)
                )
            )
            if still_fresh:
                bind_connection.auth_session_id = getattr(
                    token_info, "session_id", None
                )

        return principal_id

    async def _build_ready_payload(
        self,
        user_id: int,
        session_id: str,
        *,
        status_memo: Optional[_StatusMemo] = None,
        token_info: Optional[TokenInfo] = None,
    ) -> Dict[str, Any]:
        """Build the READY event payload."""

        # The user row, presence status and guild list are independent reads:
        # each is keyed only by the already-verified ``user_id`` and fills a
        # disjoint part of the payload. Gathering them removes three
        # sequential threadpool round trips per IDENTIFY without changing any
        # value, fallback or authorization decision.
        async def _resolve_user_data() -> Dict[str, Any]:
            fallback = {"id": str(user_id)}
            if not self._auth:
                return fallback
            # Verification already resolved the user row's username into
            # TokenInfo. Reuse that verified value instead of issuing a second
            # user-row read on every connection. Only a missing/partial verdict
            # falls back to the explicit lookup (keeps mocks/failures safe).
            verified_username = (
                getattr(token_info, "username", None)
                if token_info is not None
                else None
            )
            if verified_username:
                return {
                    "id": str(user_id),
                    "username": verified_username,
                    "discriminator": "0",
                    "avatar": None,
                    "bot": False,
                }
            try:
                user = await run_in_threadpool(self._auth.get_user, user_id)
                if user:
                    return {
                        "id": str(user_id),
                        "username": user.username,
                        "discriminator": "0",
                        "avatar": None,
                        "bot": False,
                    }
            except Exception as member_error:
                logger.debug(f"ready payload member lookup failed: {member_error}")
            return fallback

        async def _resolve_presence_status() -> str:
            # P1 parity: the client reads data.user.presence.status on boot to
            # honour the server-known status (including a persisted idle/dnd).
            # Without this object every reconnect silently reset to "online".
            if not self._presence:
                return "online"
            try:
                status_enum = await self._read_presence_status(
                    status_memo if status_memo is not None else _StatusMemo(),
                    user_id,
                )
                return (
                    status_enum.value
                    if hasattr(status_enum, "value")
                    else str(status_enum)
                )
            except Exception as status_error:
                logger.debug(f"ready payload presence status failed: {status_error}")
                return "online"

        async def _resolve_guilds() -> list:
            # Resolve guilds through the INJECTED servers boundary only, so the
            # handler stays fully self-contained (and unit tests never touch a
            # live database). Reaching into the process-global ``src.api`` here
            # used to fire a real ``get_servers`` query from an AnyIO worker
            # thread on every identify; each distinct worker thread then held a
            # SQLite pool connection in thread-local state forever, exhausting
            # the shared pool (max 16) and stalling later identifies for the
            # full connect timeout. The gateway always injects the servers
            # module, so a handler without one simply reports no guilds.
            servers_mod = self._servers
            if not servers_mod:
                return []
            try:
                servers = await run_in_threadpool(servers_mod.get_servers, user_id)
                return [
                    {
                        "id": str(server.id),
                        "name": server.name,
                        "unavailable": False,
                    }
                    for server in servers or []
                ]
            except Exception as payload_error:
                logger.debug(f"ready payload enrichment failed: {payload_error}")
                return []

        user_data, presence_status, guilds = await asyncio.gather(
            _resolve_user_data(),
            _resolve_presence_status(),
            _resolve_guilds(),
        )
        user_data["presence"] = {"status": presence_status}

        return {
            "v": 10,
            "user": user_data,
            "guilds": guilds,
            "session_id": session_id,
            "resume_gateway_url": "wss://gateway.example.com",
            "application": {"id": str(user_id), "flags": 0},
        }

    async def _dispatch_online_presence(
        self, user_id: int, *, status_memo: Optional[_StatusMemo] = None
    ) -> None:
        """Dispatch online presence to friends when user connects.

        CORRECTNESS FIX: a persisted idle/dnd status chosen by the user via
        REST must survive reconnects. Only an OFFLINE user is promoted to
        ONLINE; invisible users stay scrubbed to offline; the broadcast
        reflects the persisted custom status instead of wiping it with None.
        """
        # Set presence FIRST before dispatching
        if self._presence:
            from src.core.presence.models import UserStatus

            try:
                current_status = await self._read_presence_status(
                    status_memo if status_memo is not None else _StatusMemo(),
                    user_id,
                )
            except Exception:
                current_status = UserStatus.ONLINE

            if current_status == UserStatus.INVISIBLE:
                # An invisible user must stay invisible; dispatch as offline
                await self._dispatch_presence_to_friends(user_id, "offline", None, None)
                return

            # ``set_status`` rehydrates the row and returns it; keep the result
            # so the broadcast below does not re-read the same presence row.
            fresh_presence = None
            if current_status == UserStatus.OFFLINE:
                try:
                    fresh_presence = await run_in_threadpool(
                        self._presence.set_status, user_id, UserStatus.ONLINE
                    )
                    current_status = UserStatus.ONLINE
                    logger.debug(f"Set user {user_id} presence to ONLINE on connect")
                except Exception as e:
                    logger.warning(
                        f"Failed to set online presence for user {user_id}: {e}"
                    )

            # Reflect the persisted custom status (text and/or emoji-only) so
            # friends' clients do not see it flash to null on reconnect.
            # Reuse the row rehydrated by ``set_status`` instead of issuing a
            # second identical presence read on every connect. Paths without a
            # successful write keep the original explicit lookup and values.
            custom_text: Optional[str] = None
            custom_emoji: Optional[str] = None
            custom_expires: Optional[int] = None
            try:
                pres = fresh_presence
                if pres is None:
                    pres = await run_in_threadpool(self._presence.get_presence, user_id)
                if pres and pres.custom_status:
                    custom_text = pres.custom_status.text
                    custom_emoji = pres.custom_status.emoji
                    custom_expires = pres.custom_status.expires_at
            except Exception as e:
                logger.debug(f"Failed to read custom status for {user_id}: {e}")

            current_str = (
                current_status.value
                if hasattr(current_status, "value")
                else str(current_status)
            )
            # Then dispatch to friends with the ACTUAL persisted state.
            await self._dispatch_presence_to_friends(
                user_id, current_str, custom_text, custom_emoji, custom_expires
            )
        else:
            await self._dispatch_presence_to_friends(user_id, "online", None, None)

    async def _dispatch_presence_to_friends(
        self,
        user_id: int,
        status: str,
        custom_status: Optional[str] = None,
        custom_emoji: Optional[str] = None,
        custom_status_expires_at: Optional[int] = None,
    ) -> None:
        """Dispatch presence update to friends and server members."""
        try:
            from src.api.routes.presence import (
                _get_presence_targets,
                _presence_recipients_live_authorized,
            )

            # Use the cached target selection logic, then re-authorize LIVE.
            target_user_ids = _presence_recipients_live_authorized(
                user_id, _get_presence_targets(user_id)
            )

            if not target_user_ids:
                return

            # Dispatch presence update
            from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
            from src.core.events.models import Event
            from src.core.events.types import EventType

            if ws_is_setup():
                dispatcher = get_dispatcher()
                event = Event(
                    event_type=EventType.PRESENCE_UPDATE,
                    data={
                        "user_id": str(user_id),
                        "status": status,
                        "custom_status": custom_status,
                        "custom_emoji": custom_emoji,
                        **(
                            {"custom_status_expires_at": int(custom_status_expires_at)}
                            if custom_status_expires_at is not None
                            else {}
                        ),
                    },
                )
                # Cross-node fan-out: EventManager.dispatch() is the ONLY
                # path that publishes to the cross-worker Valkey channel.
                # The direct dispatcher call reached just this process's
                # sockets, so a friend connected to a sibling node never
                # saw the online transition. The gateway dispatcher is
                # registered as a critical subscriber, so routing via the
                # manager still delivers locally exactly once (no duplicate).
                from src.core import events as events_module

                if events_module.is_setup():
                    events_module.dispatch(event, user_ids=list(target_user_ids))
                else:
                    # Standalone/test scaffolding without the events manager
                    # keeps the historical local-only behaviour.
                    await dispatcher.dispatch_event(event, list(target_user_ids))
                logger.debug(
                    f"Dispatched presence update for user {user_id} to {len(target_user_ids)} users"
                )
        except Exception as e:
            logger.debug(f"Failed to dispatch presence: {e}")
