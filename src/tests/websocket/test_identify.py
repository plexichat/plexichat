"""Tests for gateway identify flow."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from src.api.websocket.handlers import INBOUND_RATE_LIMITS, OpcodeHandler
from src.api.websocket.intents import ALL_INTENTS, DEFAULT_INTENTS, PRIVILEGED_INTENTS
from src.api.websocket.opcodes import GatewayOpcode, GatewayCloseCode
from src.api.websocket.connection import ConnectionState
from src.api.websocket.session import SessionManager


class TestIdentifyHandler:
    """Tests for IDENTIFY opcode handling."""

    @pytest.mark.asyncio
    async def test_identify_success(
        self, opcode_handler, connection, sample_identify_payload
    ):
        """Test successful identify."""
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert response_op == GatewayOpcode.DISPATCH
        assert response_data is not None
        assert response_data["t"] == "READY"
        assert close_code is None
        assert connection.is_authenticated is True

    @pytest.mark.asyncio
    async def test_identify_sets_user_id(
        self, opcode_handler, connection, sample_identify_payload
    ):
        """Test identify sets user ID."""
        await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert connection.user_id == 12345

    @pytest.mark.asyncio
    async def test_identify_sets_session_id(
        self, opcode_handler, connection, sample_identify_payload
    ):
        """Test identify sets session ID."""
        await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert connection.session_id is not None
        # Session IDs are secrets.token_hex(16) -> exactly 32 hex chars
        assert len(connection.session_id) == 32
        assert all(c in "0123456789abcdef" for c in connection.session_id)

    @pytest.mark.asyncio
    async def test_identify_sets_intents(
        self, opcode_handler, connection, sample_identify_payload
    ):
        """Test identify sets intents."""
        await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert connection.intents == sample_identify_payload["intents"]

    @pytest.mark.asyncio
    async def test_identify_sets_state_to_ready(
        self, opcode_handler, connection, sample_identify_payload
    ):
        """Test identify sets state to READY."""
        await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert connection.state == ConnectionState.READY

    @pytest.mark.asyncio
    async def test_identify_without_token_fails(self, opcode_handler, connection):
        """Test identify without token fails."""
        payload = {"intents": 513}
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            payload,
        )

        assert close_code == GatewayCloseCode.AUTHENTICATION_FAILED

    @pytest.mark.asyncio
    async def test_identify_with_invalid_token_fails(
        self, opcode_handler, connection, mock_auth_module
    ):
        """Test identify with invalid token fails."""
        mock_auth_module.verify_token.side_effect = Exception("Invalid token")

        payload = {"token": "invalid_token", "intents": 513}
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            payload,
        )

        assert close_code == GatewayCloseCode.AUTHENTICATION_FAILED

    @pytest.mark.asyncio
    async def test_identify_with_invalid_intents_fails(
        self, opcode_handler, connection
    ):
        """Test identify with invalid intents fails."""
        payload = {"token": "test_token", "intents": -1}
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            payload,
        )

        assert close_code == GatewayCloseCode.INVALID_INTENTS

    @pytest.mark.asyncio
    async def test_identify_already_authenticated_fails(
        self, opcode_handler, authenticated_connection, sample_identify_payload
    ):
        """Test identify when already authenticated fails."""
        response_op, response_data, close_code = await opcode_handler.handle(
            authenticated_connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED

    @pytest.mark.asyncio
    async def test_identify_on_disconnected_superseded_connection_fails(
        self,
        opcode_handler,
        authenticated_connection,
        mock_auth_module,
        sample_identify_payload,
    ):
        """IDENTIFY requires a fresh socket, not merely a non-READY one.

        ``resume_session`` downgrades a superseded socket to DISCONNECTED
        without closing its websocket or clearing its identity binding, and
        the gateway loop only re-checks state before ``receive()`` -- a
        queued frame on that dead socket reaches the handler still bound
        (``user_id``/``session_id`` set) but no longer READY. A
        ``state == READY``-only guard lets it resurrect a new session.
        """
        authenticated_connection.set_disconnected()
        original_session_id = authenticated_connection.session_id

        response_op, response_data, close_code = await opcode_handler.handle(
            authenticated_connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        assert authenticated_connection.session_id == original_session_id
        assert authenticated_connection.state == ConnectionState.DISCONNECTED
        mock_auth_module.verify_token.assert_not_called()

    @pytest.mark.asyncio
    async def test_identify_bound_during_verify_is_not_overwritten(
        self,
        opcode_handler,
        connection,
        session_manager,
        mock_auth_module,
        sample_identify_payload,
    ):
        """A socket bound while the ticket verify is in flight stays bound.

        The fresh-socket check runs before the ``await``ed token verify.
        If the connection acquires an identity during that window (a
        concurrent dispatch on the same socket), creating a session
        afterwards would silently overwrite that identity -- two gateway
        sessions claiming one socket, the first orphaned.
        """
        verdict = mock_auth_module.verify_token.return_value

        def _bind_during_verify(*args, **kwargs):
            connection.set_identified(999, "f" * 32, 513)
            return verdict

        mock_auth_module.verify_token.side_effect = _bind_during_verify

        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        assert connection.user_id == 999
        assert connection.session_id == "f" * 32
        assert connection not in session_manager.get_user_connections(12345)

    @pytest.mark.asyncio
    async def test_identify_bound_during_verify_keeps_its_auth_session(
        self,
        opcode_handler,
        connection,
        mock_auth_module,
        sample_identify_payload,
    ):
        """A concurrent bind's auth-session id survives a losing verify.

        ``_verify_token`` records the verified ``TokenInfo.session_id`` on
        the connection after the awaited verify. If the socket was bound
        concurrently during that window, writing this attempt's auth
        session over the winner's corrupts revoke matching: revoking the
        winner's login would no longer match its socket. The post-verify
        re-check already refuses to overwrite the identity; the auth
        binding must likewise be left alone.
        """
        verdict = mock_auth_module.verify_token.return_value
        assert verdict.session_id == "auth-session"

        def _bind_during_verify(*args, **kwargs):
            connection.set_identified(999, "f" * 32, 513)
            connection.auth_session_id = "concurrent-auth-session"
            return verdict

        mock_auth_module.verify_token.side_effect = _bind_during_verify

        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        assert connection.user_id == 999
        assert connection.session_id == "f" * 32
        assert connection.auth_session_id == "concurrent-auth-session"

    @pytest.mark.asyncio
    async def test_identify_auth_only_bind_during_verify_keeps_its_auth_session(
        self,
        opcode_handler,
        connection,
        mock_auth_module,
        sample_identify_payload,
    ):
        """An auth-only concurrent bind survives a losing verify's bind.

        The identity-based bind guard alone misses this case: a
        concurrent attempt whose verify already bound only
        ``auth_session_id`` has not set ``user_id``/``session_id`` yet,
        so this attempt's ``_verify_token`` would pass the freshness
        check and overwrite the winner's binding with its own --
        corrupting revoke matching for the winner's socket. The loser
        must also not proceed to IDENTIFY under the winner's binding,
        or it would record the winner's login on its own gateway
        session. The post-verify re-check therefore refuses when the
        live binding is not this attempt's snapshot.
        """
        verdict = mock_auth_module.verify_token.return_value
        assert verdict.session_id == "auth-session"

        def _bind_auth_only_during_verify(*args, **kwargs):
            connection.auth_session_id = "concurrent-auth-session"
            return verdict

        mock_auth_module.verify_token.side_effect = _bind_auth_only_during_verify

        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        assert connection.user_id is None
        assert connection.session_id is None
        assert connection.auth_session_id == "concurrent-auth-session"

    @pytest.mark.asyncio
    async def test_identify_session_origin_is_attempt_snapshot_not_late_rebind(
        self,
        opcode_handler,
        session_manager,
        connection,
        mock_auth_module,
        sample_identify_payload,
    ):
        """The created session records THIS attempt's verified snapshot.

        The post-verify check proves the live binding equals this
        attempt's snapshot at that instant, but the per-user cap check
        runs between that check and ``create_session``. If a concurrent
        winner rebinds only ``auth_session_id`` during that window,
        recording the live value would tie this attempt's gateway
        session to the winner's login (a later RESUME under the
        winner's revoked login would then be admitted, and this
        attempt's own login would not match its session). The handler
        passes its verified snapshot through, so the session origin is
        the verdict this attempt actually verified under. The socket's
        own binding must record that same verdict: single-session
        revoke matches on ``connection.auth_session_id``, so leaving
        the winner's late rebind there would keep this socket open
        when this attempt's login is revoked and close it when the
        winner's is.
        """
        verdict = mock_auth_module.verify_token.return_value
        assert verdict.session_id == "auth-session"

        original_can_connect = session_manager.can_user_connect

        def _rebind_winner_during_cap_check(user_id):
            connection.auth_session_id = "concurrent-auth-session"
            return original_can_connect(user_id)

        session_manager.can_user_connect = _rebind_winner_during_cap_check

        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert response_op == GatewayOpcode.DISPATCH
        assert close_code is None
        assert connection.session_id is not None
        created = session_manager.get_session(connection.session_id)
        assert created is not None
        assert created.auth_session_id == "auth-session"
        assert connection.auth_session_id == "auth-session"

    @pytest.mark.asyncio
    async def test_identify_disconnected_during_verify_fails(
        self,
        opcode_handler,
        connection,
        mock_auth_module,
        sample_identify_payload,
    ):
        """A socket closed while verifying must not be resurrected to READY.

        Mirrors the heartbeat monitor closing the socket (identify
        deadline / missed heartbeats) during the ``await``ed verify: the
        entry fresh check already passed, so without a re-check the
        handler would ``set_identified`` a DISCONNECTED socket back to
        READY and create a live session on a dead transport.
        """
        verdict = mock_auth_module.verify_token.return_value

        def _disconnect_during_verify(*args, **kwargs):
            connection.set_disconnected()
            return verdict

        mock_auth_module.verify_token.side_effect = _disconnect_during_verify

        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        assert connection.user_id is None
        assert connection.session_id is None
        assert connection.state == ConnectionState.DISCONNECTED
        # The just-verified auth binding must not linger on the dead,
        # unauthenticated socket (a later revoke must not match it).
        assert connection.auth_session_id is None

    @pytest.mark.asyncio
    async def test_identify_with_empty_payload_fails(self, opcode_handler, connection):
        """Test identify with empty payload fails."""
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            None,
        )

        assert close_code == GatewayCloseCode.DECODE_ERROR

    @pytest.mark.asyncio
    async def test_identify_stores_properties(
        self, opcode_handler, connection, sample_identify_payload
    ):
        """Test identify stores client properties."""
        await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert connection.properties == sample_identify_payload["properties"]

    @pytest.mark.asyncio
    async def test_identify_with_compression(
        self, opcode_handler, connection, sample_identify_payload
    ):
        """Test identify with compression enabled."""
        sample_identify_payload["compress"] = True
        await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert connection.compress is True

    @pytest.mark.asyncio
    async def test_identify_ready_payload_structure(
        self, opcode_handler, connection, sample_identify_payload
    ):
        """Test READY payload has correct structure."""
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        ready_data = response_data["d"]
        assert "v" in ready_data
        assert "user" in ready_data
        assert "guilds" in ready_data
        assert "session_id" in ready_data
        assert ready_data["v"] == 10

    @pytest.mark.asyncio
    async def test_identify_ready_contains_user_info(
        self, opcode_handler, connection, sample_identify_payload
    ):
        """Test READY payload contains user info."""
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        user = response_data["d"]["user"]
        assert "id" in user
        assert "username" in user

    @pytest.mark.asyncio
    async def test_identify_increments_sequence(
        self, opcode_handler, connection, sample_identify_payload
    ):
        """Test identify increments sequence number."""
        assert connection.sequence == 0
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert response_data["s"] == 1
        assert connection.sequence == 1


class TestIdentifyRateLimit:
    """Tests for identify rate limiting."""

    @pytest.mark.asyncio
    async def test_identify_respects_max_connections(
        self, opcode_handler, session_manager, mock_websocket, sample_identify_payload
    ):
        """Test identify respects max connections per user."""
        from src.api.websocket.connection import Connection

        for i in range(5):
            conn = Connection(
                websocket=mock_websocket,
                connection_id=session_manager.generate_connection_id(),
                heartbeat_interval_ms=45000,
            )
            session_manager.add_connection(conn)
            await opcode_handler.handle(
                conn, GatewayOpcode.IDENTIFY, sample_identify_payload
            )

        new_conn = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(new_conn)
        response_op, response_data, close_code = await opcode_handler.handle(
            new_conn,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert close_code == GatewayCloseCode.RATE_LIMITED

    @pytest.mark.asyncio
    async def test_identify_loop_is_capped_before_dispatch(self, monkeypatch):
        """Over-budget IDENTIFY frames never reach the handler (5 per 10 s).

        The per-opcode ceiling is the only bound on ticket verification plus
        the READY read fan-out; the table entry alone (asserted elsewhere) does
        not prove it is enforced on the IDENTIFY path. RESUME has the same
        behavioural pin, IDENTIFY did not.
        """
        handler = OpcodeHandler(session_manager=SessionManager())
        identify_mock = AsyncMock(return_value=(None, None, None))
        monkeypatch.setattr(
            handler._connection_handler, "handle_identify", identify_mock
        )

        conn = SimpleNamespace(
            connection_id="identify-throttle-conn",
            _inbound_rate_buckets={},
            is_authenticated=False,
            is_selftest=False,
            user_id=None,
        )
        budget = INBOUND_RATE_LIMITS[int(GatewayOpcode.IDENTIFY)][0]
        for _ in range(budget + 5):
            outcome = await handler.handle(
                conn, int(GatewayOpcode.IDENTIFY), {"token": "test_token"}
            )
            # Dropped frames are silent: no close, no response.
            assert outcome == (None, None, None)

        assert identify_mock.await_count == budget


class TestIdentifyPayloadShape:
    """Payload-shape errors map to the documented close codes, never raise.

    ``docs/websocket/connection.md`` documents: missing/invalid token -> 4004,
    invalid intents -> 4013, privileged intents -> 4014, empty/invalid ``d`` or
    invalid properties -> 4002. The receive loop has no per-frame exception
    guard, so a shape error that escapes the handler tears the socket down
    without a protocol close code instead of answering the documented one.
    """

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "payload",
        [
            [1, 2],  # truthy non-objects: these used to raise AttributeError
            "token",
            5,
            True,
            1.5,
        ],
    )
    async def test_truthy_non_object_payload_is_decode_error(
        self, opcode_handler, connection, payload
    ):
        response_op, response_data, close_code = await opcode_handler.handle(
            connection, GatewayOpcode.IDENTIFY, payload
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.DECODE_ERROR

    @pytest.mark.asyncio
    async def test_empty_object_payload_is_decode_error(
        self, opcode_handler, connection
    ):
        response_op, response_data, close_code = await opcode_handler.handle(
            connection, GatewayOpcode.IDENTIFY, {}
        )

        assert (response_op, response_data) == (None, None)
        assert close_code == GatewayCloseCode.DECODE_ERROR

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "token",
        [
            None,
            5,
            True,
            ["test_token"],
            {"value": "test_token"},
            "",
            "bad token",
            "bad\x00token",
            "x" * 4097,
        ],
    )
    async def test_invalid_token_is_authentication_failed(
        self, opcode_handler, connection, token
    ):
        response_op, response_data, close_code = await opcode_handler.handle(
            connection, GatewayOpcode.IDENTIFY, {"token": token, "intents": 513}
        )

        assert (response_op, response_data) == (None, None)
        assert close_code == GatewayCloseCode.AUTHENTICATION_FAILED
        assert connection.user_id is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "intents",
        [
            -1,
            ALL_INTENTS + 1,
            1 << 22,
            # An undefined bit outranks a privileged one: the mask is invalid
            # before the privilege gate is consulted (4013, not 4014).
            PRIVILEGED_INTENTS | (1 << 22),
            True,
            False,
            "1",
            1.0,
            None,
            [],
            {},
        ],
    )
    async def test_invalid_intents_is_invalid_intents(
        self, opcode_handler, connection, intents
    ):
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            {"token": "test_token", "intents": intents},
        )

        assert (response_op, response_data) == (None, None)
        assert close_code == GatewayCloseCode.INVALID_INTENTS
        assert connection.intents == 0

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "intents",
        [0, 1, DEFAULT_INTENTS, ALL_INTENTS & ~PRIVILEGED_INTENTS],
    )
    async def test_valid_non_privileged_intents_accepted(
        self, opcode_handler, connection, intents
    ):
        response_op, _, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            {"token": "test_token", "intents": intents},
        )

        assert close_code is None
        assert response_op == GatewayOpcode.DISPATCH
        assert connection.intents == intents

    @pytest.mark.asyncio
    async def test_omitted_intents_uses_server_default(
        self, opcode_handler, connection
    ):
        response_op, _, close_code = await opcode_handler.handle(
            connection, GatewayOpcode.IDENTIFY, {"token": "test_token"}
        )

        assert close_code is None
        assert response_op == GatewayOpcode.DISPATCH
        assert connection.intents == DEFAULT_INTENTS

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "properties",
        [
            [],
            "x",
            5,
            True,
            {f"k{i}": "v" for i in range(17)},
            {"k" * 257: "v"},
            {"os": "x" * 257},
        ],
    )
    async def test_invalid_properties_is_decode_error(
        self, opcode_handler, connection, properties
    ):
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            {"token": "test_token", "properties": properties},
        )

        assert (response_op, response_data) == (None, None)
        assert close_code == GatewayCloseCode.DECODE_ERROR
        assert connection.properties == {}

    @pytest.mark.asyncio
    async def test_properties_at_bound_stored_verbatim(
        self, opcode_handler, connection
    ):
        properties = {f"k{i}": "v" for i in range(16)}
        response_op, _, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            {"token": "test_token", "properties": properties},
        )

        assert close_code is None
        assert response_op == GatewayOpcode.DISPATCH
        assert connection.properties == properties


class TestIdentifyShardAndVersionFields:
    """Shard and API/client-version fields are not negotiated by this gateway.

    ``docs/websocket/close-codes.md`` documents ``INVALID_SHARD`` (4010),
    ``SHARDING_REQUIRED`` (4011), ``INVALID_API_VERSION`` (4012) and
    ``VERSION_OUTDATED`` (4015) as defined for protocol compatibility but not
    emitted by any current handler; ``VERSION_CHECK`` (op 13) is a documented
    soft-reject. IDENTIFY must therefore tolerate (ignore) these fields, and
    READY keeps advertising the gateway version it implements (``v`` = 10).
    If sharding or version negotiation is ever implemented, this class is the
    contract to update together with the close-code docs.
    """

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "shard",
        [
            [0, 1],
            [0, 0],
            [1, 1],
            [5, 2],  # index >= count
            [-1, 2],
            [0],  # wrong arity
            "x",
            None,
            {"id": 0, "count": 1},
        ],
    )
    async def test_shard_fields_ignored(self, opcode_handler, connection, shard):
        response_op, _, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            {"token": "test_token", "shard": shard},
        )

        assert close_code is None
        assert response_op == GatewayOpcode.DISPATCH

    @pytest.mark.asyncio
    @pytest.mark.parametrize("version", [0, 9, 10, 11, 999, "10", None, {"major": 1}])
    async def test_api_version_field_ignored_ready_advertises_10(
        self, opcode_handler, connection, version
    ):
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            {"token": "test_token", "v": version},
        )

        assert close_code is None
        assert response_op == GatewayOpcode.DISPATCH
        assert response_data["d"]["v"] == 10

    @pytest.mark.asyncio
    @pytest.mark.parametrize("payload", [{"version": "0.0.0"}, "1.2.3", None, [1, 2]])
    async def test_version_check_opcode_soft_rejected(
        self, opcode_handler, connection, payload
    ):
        response_op, response_data, close_code = await opcode_handler.handle(
            connection, GatewayOpcode.VERSION_CHECK, payload
        )

        assert (response_op, response_data, close_code) == (None, None, None)
        assert connection.state not in (
            ConnectionState.DISCONNECTING,
            ConnectionState.DISCONNECTED,
        )


class TestIdentifyDuplicateOnOneSocket:
    """A socket identifies at most once, and only a success binds it."""

    @pytest.mark.asyncio
    async def test_second_identify_does_not_reverify_or_create_session(
        self,
        opcode_handler,
        session_manager,
        connection,
        mock_auth_module,
        sample_identify_payload,
    ):
        response_op, _, close_code = await opcode_handler.handle(
            connection, GatewayOpcode.IDENTIFY, sample_identify_payload
        )
        assert response_op == GatewayOpcode.DISPATCH
        assert close_code is None
        session_id = connection.session_id
        verify_calls = mock_auth_module.verify_token.call_count

        response_op, response_data, close_code = await opcode_handler.handle(
            connection, GatewayOpcode.IDENTIFY, sample_identify_payload
        )

        assert (response_op, response_data) == (None, None)
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        # The duplicate is refused before the ticket is verified again and
        # before a second session could be created for the same socket.
        assert mock_auth_module.verify_token.call_count == verify_calls
        assert connection.session_id == session_id
        assert session_manager.get_stats()["total_sessions"] == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bad_intents", [-1, ALL_INTENTS + 1, True])
    async def test_rejected_identify_leaves_socket_identifiable(
        self, opcode_handler, connection, sample_identify_payload, bad_intents
    ):
        _, _, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            {"token": "test_token", "intents": bad_intents},
        )
        assert close_code == GatewayCloseCode.INVALID_INTENTS
        assert connection.user_id is None
        assert connection.session_id is None
        assert connection.auth_session_id is None

        response_op, _, close_code = await opcode_handler.handle(
            connection, GatewayOpcode.IDENTIFY, sample_identify_payload
        )

        assert close_code is None
        assert response_op == GatewayOpcode.DISPATCH
        assert connection.is_authenticated is True
