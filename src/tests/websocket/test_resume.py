"""Tests for gateway session resume."""

import pytest
import time

from src.api.websocket.opcodes import GatewayOpcode, GatewayCloseCode
from src.api.websocket.connection import Connection, ConnectionState
from src.api.websocket.session import Session


class TestResumeHandler:
    """Tests for RESUME opcode handling."""

    @pytest.mark.asyncio
    async def test_resume_success(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        mock_auth_module,
        sample_identify_payload,
    ):
        """Test successful resume."""
        conn1 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn1)
        await opcode_handler.handle(
            conn1, GatewayOpcode.IDENTIFY, sample_identify_payload
        )
        session_id = conn1.session_id
        seq = conn1.sequence

        conn2 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn2)

        resume_payload = {
            "token": sample_identify_payload["token"],
            "session_id": session_id,
            "seq": seq,
        }

        response_op, response_data, close_code = await opcode_handler.handle(
            conn2,
            GatewayOpcode.RESUME,
            resume_payload,
        )

        assert response_op == GatewayOpcode.DISPATCH
        assert response_data["t"] == "RESUMED"
        assert close_code is None
        assert conn2.is_authenticated is True

    @pytest.mark.asyncio
    async def test_resume_on_identified_connection_is_rejected(
        self,
        opcode_handler,
        session_manager,
        authenticated_connection,
        mock_websocket,
    ):
        """RESUME is only valid on a fresh, unauthenticated socket.

        IDENTIFY already refuses a second authentication on a READY
        connection (ALREADY_AUTHENTICATED); RESUME must mirror it. Without
        the guard an identified socket could resume a *different* live
        session of the same user: ``resume_session`` disconnects that
        session's current socket, rebinds this connection to the other
        session (sequence/intents/session_id) and overwrites its
        ``auth_session_id`` binding -- hijacking the other tab/device's
        session and its replay buffer while this connection's original
        session keeps pointing at the same socket.
        """
        other_conn = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(other_conn)
        other_session = session_manager.create_session(
            other_conn, user_id=12345, intents=513
        )
        other_conn.set_identified(12345, other_session.session_id, 513)
        original_session_id = authenticated_connection.session_id

        response_op, response_data, close_code = await opcode_handler.handle(
            authenticated_connection,
            GatewayOpcode.RESUME,
            {
                "token": "test_token",
                "session_id": other_session.session_id,
                "seq": 0,
            },
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        # Neither session changed hands, and the other live socket was not
        # disconnected by the refused resume.
        assert authenticated_connection.session_id == original_session_id
        assert authenticated_connection.is_authenticated is True
        assert other_conn.is_authenticated is True
        resumed = session_manager.get_session(other_session.session_id)
        assert resumed is not None
        assert resumed.connection_id == other_conn.connection_id

    @pytest.mark.asyncio
    async def test_resume_on_disconnected_superseded_connection_is_rejected(
        self,
        opcode_handler,
        session_manager,
        authenticated_connection,
        mock_websocket,
        mock_auth_module,
    ):
        """A superseded (DISCONNECTED but still bound) socket cannot RESUME.

        Mirrors the IDENTIFY case: ``resume_session`` sets the old socket
        DISCONNECTED without closing it or clearing its binding, so a
        ``state == READY``-only guard is bypassed by any frame already
        queued on that socket when it was superseded -- it could then
        resume (hijack) a different live session of the same user.
        """
        other_conn = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(other_conn)
        other_session = session_manager.create_session(
            other_conn, user_id=12345, intents=513
        )
        other_conn.set_identified(12345, other_session.session_id, 513)
        original_session_id = authenticated_connection.session_id
        authenticated_connection.set_disconnected()

        response_op, response_data, close_code = await opcode_handler.handle(
            authenticated_connection,
            GatewayOpcode.RESUME,
            {
                "token": "test_token",
                "session_id": other_session.session_id,
                "seq": 0,
            },
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        assert authenticated_connection.session_id == original_session_id
        assert other_conn.is_authenticated is True
        resumed = session_manager.get_session(other_session.session_id)
        assert resumed is not None
        assert resumed.connection_id == other_conn.connection_id
        mock_auth_module.verify_token.assert_not_called()

    @pytest.mark.asyncio
    async def test_resume_bound_during_verify_is_rejected(
        self,
        opcode_handler,
        session_manager,
        connection,
        mock_auth_module,
    ):
        """A socket bound while the RESUME ticket verify is in flight is refused.

        The fresh-socket check runs before the ``await``ed token verify.
        If the resuming socket acquires an identity during that window,
        ``resume_session`` would still disconnect the target session's
        live socket and rebind this one -- two gateway sessions claiming
        one socket, the target session hijacked from its live owner.
        """
        other_conn = Connection(
            websocket=connection.websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(other_conn)
        other_session = session_manager.create_session(
            other_conn, user_id=12345, intents=513
        )
        other_conn.set_identified(12345, other_session.session_id, 513)
        session_manager.add_connection(connection)
        verdict = mock_auth_module.verify_token.return_value

        def _bind_during_verify(*args, **kwargs):
            connection.set_identified(12345, "e" * 32, 513)
            return verdict

        mock_auth_module.verify_token.side_effect = _bind_during_verify

        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.RESUME,
            {
                "token": "test_token",
                "session_id": other_session.session_id,
                "seq": 0,
            },
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        assert connection.session_id == "e" * 32
        assert other_conn.is_authenticated is True
        resumed = session_manager.get_session(other_session.session_id)
        assert resumed is not None
        assert resumed.connection_id == other_conn.connection_id

    @pytest.mark.asyncio
    async def test_resume_response_shape_matches_replay_ceiling(
        self, opcode_handler, session_manager, mock_websocket
    ):
        """RESUMED is ``{t, s, d}`` with the session high-water mark.

        The ``s`` the client receives is the same mark that bounds the replay
        window, so a frame at or below it is never sent live *and* replayed.
        """
        conn1 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn1)
        session = session_manager.create_session(conn1, user_id=12345, intents=513)
        for seq in (1, 2):
            session_manager.record_event(
                session.session_id,
                {"op": 0, "t": "TEST", "s": seq, "d": {"seq": seq}},
            )

        conn2 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn2)

        response_op, response_data, close_code = await opcode_handler.handle(
            conn2,
            GatewayOpcode.RESUME,
            {
                "token": "test_token",
                "session_id": session.session_id,
                "seq": 0,
            },
        )

        assert response_op == GatewayOpcode.DISPATCH
        assert response_data == {"t": "RESUMED", "s": 2, "d": {}}
        assert close_code is None
        assert conn2.resume_replay_ceiling == 2
        assert conn2.sequence == 2

    @pytest.mark.asyncio
    async def test_resume_invalid_session_id(self, opcode_handler, connection):
        """Test resume with invalid session ID."""
        resume_payload = {
            "token": "test_token",
            "session_id": "invalid_session_id",
            "seq": 0,
        }

        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.RESUME,
            resume_payload,
        )

        assert response_op == GatewayOpcode.INVALID_SESSION
        assert response_data["d"] is False

    @pytest.mark.asyncio
    async def test_resume_invalid_token(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        mock_auth_module,
        sample_identify_payload,
    ):
        """Test resume with invalid token."""
        conn1 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn1)
        await opcode_handler.handle(
            conn1, GatewayOpcode.IDENTIFY, sample_identify_payload
        )
        session_id = conn1.session_id

        mock_auth_module.verify_token.side_effect = Exception("Invalid token")

        conn2 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn2)

        resume_payload = {
            "token": "invalid_token",
            "session_id": session_id,
            "seq": 0,
        }

        response_op, response_data, close_code = await opcode_handler.handle(
            conn2,
            GatewayOpcode.RESUME,
            resume_payload,
        )

        assert response_op == GatewayOpcode.INVALID_SESSION

    @pytest.mark.asyncio
    async def test_resume_without_token(self, opcode_handler, connection):
        """Test resume without token."""
        resume_payload = {
            "session_id": "some_session",
            "seq": 0,
        }

        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.RESUME,
            resume_payload,
        )

        assert response_op == GatewayOpcode.INVALID_SESSION

    @pytest.mark.asyncio
    async def test_resume_without_session_id(self, opcode_handler, connection):
        """Test resume without session ID."""
        resume_payload = {
            "token": "test_token",
            "seq": 0,
        }

        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.RESUME,
            resume_payload,
        )

        assert response_op == GatewayOpcode.INVALID_SESSION

    @pytest.mark.asyncio
    async def test_resume_empty_payload(self, opcode_handler, connection):
        """Test resume with empty payload."""
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.RESUME,
            None,
        )

        assert close_code == GatewayCloseCode.DECODE_ERROR

    @pytest.mark.asyncio
    async def test_resume_rejects_malformed_sequence(self, opcode_handler, connection):
        """Malformed sequence values must not escape the gateway handler."""
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.RESUME,
            {
                "token": "test_token",
                "session_id": "session",
                "seq": "not-a-number",
            },
        )

        assert response_op == GatewayOpcode.INVALID_SESSION
        assert response_data["d"] is False
        assert close_code is None

    @pytest.mark.asyncio
    async def test_resume_rejects_negative_sequence(self, opcode_handler, connection):
        """Negative sequence values are invalid resume cursors."""
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.RESUME,
            {
                "token": "test_token",
                "session_id": "session",
                "seq": -1,
            },
        )

        assert response_op == GatewayOpcode.INVALID_SESSION
        assert response_data["d"] is False
        assert close_code is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("invalid_seq", ["1", 1.5, True])
    async def test_resume_rejects_non_integer_sequence(
        self, opcode_handler, connection, invalid_seq
    ):
        """Resume cursors must remain JSON integers for replay safety."""
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.RESUME,
            {
                "token": "test_token",
                "session_id": "session",
                "seq": invalid_seq,
            },
        )

        assert response_op == GatewayOpcode.INVALID_SESSION
        assert response_data["d"] is False
        assert close_code is None


class TestSessionManagement:
    """Tests for session management."""

    def test_create_session(self, session_manager, connection):
        """Test creating a session."""
        session_manager.add_connection(connection)
        session = session_manager.create_session(connection, user_id=12345, intents=513)

        assert session is not None
        assert session.session_id is not None
        assert session.user_id == 12345
        assert session.intents == 513

    def test_get_session(self, session_manager, connection):
        """Test getting a session."""
        session_manager.add_connection(connection)
        session = session_manager.create_session(connection, user_id=12345, intents=513)

        retrieved = session_manager.get_session(session.session_id)
        assert retrieved is not None
        assert retrieved.session_id == session.session_id

    def test_remove_session(self, session_manager, connection):
        """Test removing a session."""
        session_manager.add_connection(connection)
        session = session_manager.create_session(connection, user_id=12345, intents=513)

        removed = session_manager.remove_session(session.session_id)
        assert removed is not None

        retrieved = session_manager.get_session(session.session_id)
        assert retrieved is None

    def test_can_resume_session_valid(self, session_manager, connection):
        """Test can_resume_session with valid session."""
        session_manager.add_connection(connection)
        session = session_manager.create_session(connection, user_id=12345, intents=513)

        can_resume = session_manager.can_resume_session(session.session_id, 12345)
        assert can_resume is True

    def test_can_resume_session_wrong_user(self, session_manager, connection):
        """Test can_resume_session with wrong user."""
        session_manager.add_connection(connection)
        session = session_manager.create_session(connection, user_id=12345, intents=513)

        can_resume = session_manager.can_resume_session(session.session_id, 99999)
        assert can_resume is False

    def test_can_resume_session_invalid_id(self, session_manager):
        """Test can_resume_session with invalid session ID."""
        can_resume = session_manager.can_resume_session("invalid_id", 12345)
        assert can_resume is False


class TestSessionTimeout:
    """Tests for session timeout."""

    def test_session_timeout_removes_stale(self, session_manager, connection):
        """Test stale sessions are removed."""
        session_manager.add_connection(connection)
        session = session_manager.create_session(connection, user_id=12345, intents=513)

        session.last_activity = time.monotonic() - 120

        session_manager.remove_connection(connection.connection_id)

        removed = session_manager.cleanup_stale_sessions()
        assert removed >= 1

    def test_session_not_removed_if_active(self, session_manager, connection):
        """Test active sessions are not removed."""
        session_manager.add_connection(connection)
        session_manager.create_session(connection, user_id=12345, intents=513)

        removed = session_manager.cleanup_stale_sessions()
        assert removed == 0


class TestEventReplay:
    """Tests for event replay on resume."""

    def test_record_event(self, session_manager, connection):
        """Test recording events for replay."""
        session_manager.add_connection(connection)
        session = session_manager.create_session(connection, user_id=12345, intents=513)

        event = {"op": 0, "t": "MESSAGE_CREATE", "s": 1, "d": {}}
        session_manager.record_event(session.session_id, event)

        events = session_manager.get_replay_events(session.session_id, 0)
        assert len(events) == 1
        assert events[0]["t"] == "MESSAGE_CREATE"

    def test_get_replay_events_after_sequence(self, session_manager, connection):
        """Test getting events after a sequence number."""
        session_manager.add_connection(connection)
        session = session_manager.create_session(connection, user_id=12345, intents=513)

        for i in range(5):
            event = {"op": 0, "t": "MESSAGE_CREATE", "s": i + 1, "d": {}}
            session_manager.record_event(session.session_id, event)

        events = session_manager.get_replay_events(session.session_id, 3)
        assert len(events) == 2
        assert events[0]["s"] == 4
        assert events[1]["s"] == 5

    def test_replay_events_limit(self, session_manager, connection):
        """Test replay events are limited."""
        session_manager.add_connection(connection)
        session = session_manager.create_session(connection, user_id=12345, intents=513)

        for i in range(150):
            event = {"op": 0, "t": "MESSAGE_CREATE", "s": i + 1, "d": {}}
            session_manager.record_event(session.session_id, event)

        events = session_manager.get_replay_events(session.session_id, 0)
        assert len(events) <= 100

    def test_get_replay_events_invalid_session(self, session_manager):
        """Test getting replay events for invalid session."""
        events = session_manager.get_replay_events("invalid_id", 0)
        assert events == []


class TestResumeAuthSessionBinding:
    """A gateway session belongs to the auth session that created it.

    RESUME re-verifies a token and checks the *user*, but before this
    binding a token from any other auth session of the same user (e.g. a
    second login after the originating device was revoked) could resume
    the session and replay frames buffered for the revoked login.
    """

    @pytest.mark.asyncio
    async def test_resume_under_different_auth_session_is_rejected(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        mock_auth_module,
        sample_identify_payload,
    ):
        conn1 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn1)
        await opcode_handler.handle(
            conn1, GatewayOpcode.IDENTIFY, sample_identify_payload
        )
        session_id = conn1.session_id
        # The gateway session recorded the originating auth binding.
        created = session_manager.get_session(session_id)
        assert created.auth_session_id == "auth-session"

        # Same user, different auth session (a second login).
        mock_auth_module.verify_token.return_value.session_id = "other-login"
        conn2 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn2)
        response_op, response_data, close_code = await opcode_handler.handle(
            conn2,
            GatewayOpcode.RESUME,
            {"token": "test_token", "session_id": session_id, "seq": 0},
        )

        assert response_op == GatewayOpcode.INVALID_SESSION
        assert response_data["d"] is False
        assert close_code is None
        assert conn2.is_authenticated is False
        # The failed RESUME must not leave its auth binding recorded on
        # the still-open unauthenticated socket.
        assert conn2.auth_session_id is None
        # The session itself is untouched: still owned by its origin
        # socket, still resumable by the originating login.
        resumed = session_manager.get_session(session_id)
        assert resumed.connection_id == conn1.connection_id

    @pytest.mark.asyncio
    async def test_resume_under_same_auth_session_still_succeeds(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        mock_auth_module,
        sample_identify_payload,
    ):
        conn1 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn1)
        await opcode_handler.handle(
            conn1, GatewayOpcode.IDENTIFY, sample_identify_payload
        )
        session_id = conn1.session_id

        conn2 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn2)
        response_op, response_data, close_code = await opcode_handler.handle(
            conn2,
            GatewayOpcode.RESUME,
            {"token": "test_token", "session_id": session_id, "seq": 0},
        )

        assert response_op == GatewayOpcode.DISPATCH
        assert response_data["t"] == "RESUMED"
        assert close_code is None
        assert conn2.is_authenticated is True
        assert conn2.auth_session_id == "auth-session"

    def test_resume_session_directly_refuses_different_auth_session(
        self, session_manager, connection, mock_websocket
    ):
        """Direct ``resume_session`` callers get the same binding check."""
        connection.auth_session_id = 111
        session = session_manager.create_session(connection, user_id=12345, intents=513)
        assert session.auth_session_id == 111

        intruder = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        intruder.auth_session_id = 222
        session_manager.add_connection(intruder)
        assert session_manager.resume_session(intruder, session.session_id, 0) is None
        assert session.connection_id == connection.connection_id
        assert intruder.is_authenticated is False

        # The originating binding resumes, and can_resume agrees throughout.
        assert (
            session_manager.can_resume_session(
                session.session_id, 12345, auth_session_id=222
            )
            is False
        )
        assert (
            session_manager.can_resume_session(
                session.session_id, 12345, auth_session_id=111
            )
            is True
        )

    def test_resume_session_revalidates_origin_under_lock_after_cap_check(
        self, session_manager, connection, mock_websocket
    ):
        """A winner healing an unbound session in the cap window wins.

        ``resume_session`` adjudicates the presenter snapshot against
        the session origin before the per-user cap check, then takes
        over/heals the session under the lock. Between that check and
        the lock, a concurrent winner resuming the same unbound
        session can heal its origin to the winner's login. Re-reading
        the origin only to decide ``is None`` at heal time is not
        enough: this presenter verified under a different login, so
        adjudicating again under the lock must refuse the takeover
        instead of letting the presenter own a session now bound to
        the winner's login (replaying its buffer under that origin).
        """
        connection.auth_session_id = None
        session = session_manager.create_session(
            connection, user_id=12345, intents=513, auth_session_id=None
        )
        assert session.auth_session_id is None
        # Dead old socket: resume allocates a new counted slot, so the
        # cap check runs between the origin check and the lock section.
        session.connection_id = "dead-old-conn"

        intruder = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        intruder.auth_session_id = 111
        session_manager.add_connection(intruder)

        def _winner_heals_during_cap_check(_user_id):
            session.auth_session_id = 222
            return True

        session_manager.can_user_connect = _winner_heals_during_cap_check

        assert (
            session_manager.resume_session(
                intruder, session.session_id, 0, auth_session_id=111
            )
            is None
        )
        assert session.connection_id == "dead-old-conn"
        assert session.auth_session_id == 222
        assert intruder.is_authenticated is False

    @pytest.mark.asyncio
    async def test_failed_bot_verification_does_not_bind_auth_session(
        self, opcode_handler, session_manager, mock_websocket, mock_auth_module
    ):
        """A bot verdict failing closed must not bind an auth session.

        ``_verify_token`` used to record ``auth_session_id`` before the
        bot principal checks, so a rejected verification left a binding
        on the (still-open, unauthenticated) RESUME socket.
        """
        from src.core.auth.models import TokenInfo

        mock_auth_module.verify_token.return_value = TokenInfo(
            valid=True,
            token_type="bot",
            account_id=None,
            user_id=12345,
            session_id=555,
            permissions={},
            rate_limit_tier="free",
            expires_at=None,
            username="bot",
            account_type="bot",
        )
        conn = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn)
        response_op, response_data, close_code = await opcode_handler.handle(
            conn,
            GatewayOpcode.RESUME,
            {"token": "test_token", "session_id": "some_session", "seq": 0},
        )

        assert response_op == GatewayOpcode.INVALID_SESSION
        assert conn.auth_session_id is None
        assert conn.is_authenticated is False

    @pytest.mark.asyncio
    async def test_failed_resume_does_not_clobber_concurrent_auth_binding(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        mock_auth_module,
    ):
        """A concurrent bind during can_resume keeps its auth-session id.

        The RESUME failure path clears the just-verified
        ``auth_session_id`` so a failed attempt leaves no binding on the
        still-open socket. That clear must be scoped to this attempt: if
        the socket was bound concurrently while ``can_resume_session``
        ran, nulling the binding would strip the winner's auth session
        and a later single-session revoke for the winner's login would
        fail to match its socket.
        """
        conn = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn)

        def _bind_and_refuse(session_id, user_id, auth_session_id=None):
            conn.set_identified(999, "f" * 32, 513)
            conn.auth_session_id = "concurrent-auth-session"
            return False

        session_manager.can_resume_session = _bind_and_refuse

        response_op, response_data, close_code = await opcode_handler.handle(
            conn,
            GatewayOpcode.RESUME,
            {"token": "test_token", "session_id": "a" * 32, "seq": 0},
        )

        assert response_op == GatewayOpcode.INVALID_SESSION
        assert response_data["d"] is False
        assert close_code is None
        assert conn.user_id == 999
        assert conn.session_id == "f" * 32
        assert conn.auth_session_id == "concurrent-auth-session"

    @pytest.mark.asyncio
    async def test_failed_resume_session_does_not_clobber_concurrent_binding(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        mock_auth_module,
        sample_identify_payload,
    ):
        """A concurrent bind during resume_session keeps its auth binding.

        Mirrors the can_resume failure path: when ``resume_session``
        returns ``None`` the handler clears its own just-verified
        binding, but must not strip a binding recorded by a concurrent
        attempt that identified this socket in the meantime.
        """
        conn1 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn1)
        await opcode_handler.handle(
            conn1, GatewayOpcode.IDENTIFY, sample_identify_payload
        )
        session_id = conn1.session_id

        conn2 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn2)

        def _bind_and_fail(connection, _session_id, _seq, auth_session_id=None):
            connection.set_identified(999, "f" * 32, 513)
            connection.auth_session_id = "concurrent-auth-session"
            return None

        session_manager.resume_session = _bind_and_fail

        response_op, response_data, close_code = await opcode_handler.handle(
            conn2,
            GatewayOpcode.RESUME,
            {"token": "test_token", "session_id": session_id, "seq": 0},
        )

        assert response_op == GatewayOpcode.INVALID_SESSION
        assert response_data["d"] is False
        assert close_code is None
        assert conn2.user_id == 999
        assert conn2.session_id == "f" * 32
        assert conn2.auth_session_id == "concurrent-auth-session"

    @pytest.mark.asyncio
    async def test_failed_resume_does_not_clobber_auth_only_concurrent_binding(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        mock_auth_module,
    ):
        """A winner that bound only ``auth_session_id`` is not cleared.

        The identity-based guard alone misses this case: a concurrent
        attempt whose ``_verify_token`` already bound its auth session
        has not set ``user_id``/``session_id`` yet, so the failed
        RESUME's clear would still pass the identity check and strip
        the winner's binding.
        """
        conn = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn)

        def _bind_auth_only_and_refuse(session_id, user_id, auth_session_id=None):
            conn.auth_session_id = "concurrent-auth-session"
            return False

        session_manager.can_resume_session = _bind_auth_only_and_refuse

        response_op, response_data, close_code = await opcode_handler.handle(
            conn,
            GatewayOpcode.RESUME,
            {"token": "test_token", "session_id": "a" * 32, "seq": 0},
        )

        assert response_op == GatewayOpcode.INVALID_SESSION
        assert response_data["d"] is False
        assert close_code is None
        assert conn.user_id is None
        assert conn.session_id is None
        assert conn.auth_session_id == "concurrent-auth-session"

    @pytest.mark.asyncio
    async def test_failed_resume_session_does_not_clobber_auth_only_binding(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        mock_auth_module,
        sample_identify_payload,
    ):
        """Auth-only winner during ``resume_session`` survives its failure.

        Mirrors the ``can_resume_session`` case: the value-conditional
        clear must leave a concurrently bound auth session (different
        from this attempt's verified one) intact.
        """
        conn1 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn1)
        await opcode_handler.handle(
            conn1, GatewayOpcode.IDENTIFY, sample_identify_payload
        )
        session_id = conn1.session_id

        conn2 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn2)

        def _bind_auth_only_and_fail(
            connection, _session_id, _seq, auth_session_id=None
        ):
            connection.auth_session_id = "concurrent-auth-session"
            return None

        session_manager.resume_session = _bind_auth_only_and_fail

        response_op, response_data, close_code = await opcode_handler.handle(
            conn2,
            GatewayOpcode.RESUME,
            {"token": "test_token", "session_id": session_id, "seq": 0},
        )

        assert response_op == GatewayOpcode.INVALID_SESSION
        assert response_data["d"] is False
        assert close_code is None
        assert conn2.user_id is None
        assert conn2.session_id is None
        assert conn2.auth_session_id == "concurrent-auth-session"

    @pytest.mark.asyncio
    async def test_auth_only_bind_during_verify_survives_failed_resume(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        mock_auth_module,
    ):
        """An auth-only winner bound during verify is neither overwritten
        nor cleared by the losing RESUME.

        ``_verify_token`` must not overwrite a concurrently bound
        ``auth_session_id`` when identity is still unset, and the handler
        must snapshot this attempt's auth session from its own token
        verdict -- otherwise the value-conditional clear on the
        ``can_resume_session`` failure would read back (and strip) the
        winner's binding as if it were this attempt's own. The loser
        must also not adjudicate or resume against the winner's binding,
        so the post-verify re-check refuses before ``can_resume_session``
        is consulted at all.
        """
        conn = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn)

        verdict = mock_auth_module.verify_token.return_value
        assert verdict.session_id == "auth-session"

        def _bind_auth_only_during_verify(*args, **kwargs):
            conn.auth_session_id = "concurrent-auth-session"
            return verdict

        mock_auth_module.verify_token.side_effect = _bind_auth_only_during_verify
        session_manager.can_resume_session = lambda *args, **kwargs: False

        response_op, response_data, close_code = await opcode_handler.handle(
            conn,
            GatewayOpcode.RESUME,
            {"token": "test_token", "session_id": "a" * 32, "seq": 0},
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        assert conn.user_id is None
        assert conn.session_id is None
        assert conn.auth_session_id == "concurrent-auth-session"

    @pytest.mark.asyncio
    async def test_auth_only_bind_during_verify_cannot_borrow_winner_binding_to_resume(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        mock_auth_module,
        sample_identify_payload,
    ):
        """A losing RESUME must not borrow the winner's auth binding.

        The target session was created under the winner's auth session.
        This attempt verified under a DIFFERENT auth session of the
        same user, but the winner bound its auth session on the socket
        during the verify. Reading ``connection.auth_session_id`` back
        for ``can_resume_session`` (as the handler used to) would
        adjudicate the loser against the winner's binding, pass, and
        resume the session -- resurrecting it for a presenter whose own
        login was never admitted. The snapshot mismatch must refuse.
        """
        conn1 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn1)
        winner_verdict = mock_auth_module.verify_token.return_value
        winner_verdict.session_id = "concurrent-auth-session"
        await opcode_handler.handle(
            conn1, GatewayOpcode.IDENTIFY, sample_identify_payload
        )
        session_id = conn1.session_id
        assert session_id is not None
        assert conn1.auth_session_id == "concurrent-auth-session"

        conn2 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn2)

        loser_verdict = mock_auth_module.verify_token.return_value
        loser_verdict.session_id = "auth-session"

        def _bind_winner_during_verify(*args, **kwargs):
            conn2.auth_session_id = "concurrent-auth-session"
            return loser_verdict

        mock_auth_module.verify_token.side_effect = _bind_winner_during_verify

        response_op, response_data, close_code = await opcode_handler.handle(
            conn2,
            GatewayOpcode.RESUME,
            {"token": "test_token", "session_id": session_id, "seq": 0},
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        assert conn2.user_id is None
        assert conn2.session_id is None
        assert conn2.auth_session_id == "concurrent-auth-session"
        # The winner's session was not taken over.
        resumed = session_manager.get_session(session_id)
        assert resumed is not None
        assert resumed.connection_id == conn1.connection_id

    @pytest.mark.asyncio
    async def test_resume_heals_unbound_session_to_attempt_snapshot_not_late_rebind(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        mock_auth_module,
        sample_identify_payload,
    ):
        """An unbound session heals to THIS attempt's snapshot, not a late rebind.

        The handler adjudicates ``can_resume_session`` against its
        verified snapshot, but ``resume_session`` used to re-read the
        live connection binding for both its defense-in-depth origin
        check and the heal that binds a legacy unbound session to the
        presenter. A concurrent winner rebinding only
        ``auth_session_id`` between those checks (here, during the
        ``can_resume_session`` call) would therefore be healed INTO
        the session entry as its origin -- borrowing the winner's
        login for a session this presenter verified under a different
        one, and breaking later origin checks for the real presenter.
        The handler passes its snapshot through, so the heal records
        the verdict this attempt verified under. The socket's own
        binding must record that same verdict for the same reason:
        single-session revoke matches on ``connection.auth_session_id``.
        """
        conn1 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn1)
        # An unbound (bot-era/legacy) gateway session: no origin login.
        mock_auth_module.verify_token.return_value.session_id = None
        await opcode_handler.handle(
            conn1, GatewayOpcode.IDENTIFY, sample_identify_payload
        )
        session_id = conn1.session_id
        assert session_id is not None
        created = session_manager.get_session(session_id)
        assert created is not None
        assert created.auth_session_id is None

        conn2 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn2)
        mock_auth_module.verify_token.return_value.session_id = "auth-session"

        original_can_resume = session_manager.can_resume_session

        def _rebind_winner_after_can_resume(*args, **kwargs):
            verdict = original_can_resume(*args, **kwargs)
            conn2.auth_session_id = "concurrent-auth-session"
            return verdict

        session_manager.can_resume_session = _rebind_winner_after_can_resume

        response_op, response_data, close_code = await opcode_handler.handle(
            conn2,
            GatewayOpcode.RESUME,
            {"token": "test_token", "session_id": session_id, "seq": 0},
        )

        assert response_op == GatewayOpcode.DISPATCH
        assert response_data is not None
        assert response_data["t"] == "RESUMED"
        assert close_code is None
        healed = session_manager.get_session(session_id)
        assert healed is not None
        assert healed.auth_session_id == "auth-session"
        assert healed.connection_id == conn2.connection_id
        assert conn2.auth_session_id == "auth-session"


class TestResumeEdgeRecovery:
    """RESUME edge behavior: expiry, duplicate attempts and replay gaps.

    Every refusal here answers ``INVALID_SESSION`` with ``d: false`` and
    leaves the socket open, so the client's documented recovery is a fresh
    ``IDENTIFY`` on the same socket.
    """

    @staticmethod
    def _fresh_connection(session_manager, mock_websocket):
        conn = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn)
        return conn

    @pytest.mark.asyncio
    async def test_expired_session_resume_is_invalid_and_reidentify_recovers(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        sample_identify_payload,
    ):
        """A session past the inactivity timeout is refused and re-identified.

        ``can_resume_session`` drops the timed-out session, so the RESUME
        cannot resurrect it; the same socket must stay usable for a fresh
        IDENTIFY (the client's ``INVALID_SESSION`` branch).
        """
        origin = self._fresh_connection(session_manager, mock_websocket)
        await opcode_handler.handle(
            origin, GatewayOpcode.IDENTIFY, sample_identify_payload
        )
        session_id = origin.session_id
        session = session_manager.get_session(session_id)
        assert session is not None
        # Past the 60s inactivity timeout. Nothing refreshes activity on a
        # failed RESUME, so the session is unrecoverable.
        session.last_activity_epoch = time.time() - 61

        resumer = self._fresh_connection(session_manager, mock_websocket)
        response_op, response_data, close_code = await opcode_handler.handle(
            resumer,
            GatewayOpcode.RESUME,
            {
                "token": sample_identify_payload["token"],
                "session_id": session_id,
                "seq": 0,
            },
        )

        assert response_op == GatewayOpcode.INVALID_SESSION
        assert response_data == {"d": False}
        assert close_code is None
        assert session_manager.get_session(session_id) is None
        assert resumer.is_authenticated is False

        # RECOVERY: the refused socket is still fresh, so IDENTIFY starts a
        # new session instead of being rejected as already authenticated.
        response_op, response_data, close_code = await opcode_handler.handle(
            resumer, GatewayOpcode.IDENTIFY, sample_identify_payload
        )
        assert response_op == GatewayOpcode.DISPATCH
        assert response_data["t"] == "READY"
        assert close_code is None
        assert resumer.is_authenticated is True
        assert resumer.session_id != session_id

    @pytest.mark.asyncio
    async def test_duplicate_resume_on_same_socket_is_refused(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        sample_identify_payload,
    ):
        """A second RESUME on an already-resumed socket changes nothing."""
        origin = self._fresh_connection(session_manager, mock_websocket)
        await opcode_handler.handle(
            origin, GatewayOpcode.IDENTIFY, sample_identify_payload
        )
        session_id = origin.session_id

        resumer = self._fresh_connection(session_manager, mock_websocket)
        payload = {
            "token": sample_identify_payload["token"],
            "session_id": session_id,
            "seq": origin.sequence,
        }
        response_op, response_data, close_code = await opcode_handler.handle(
            resumer, GatewayOpcode.RESUME, payload
        )
        assert response_op == GatewayOpcode.DISPATCH
        assert response_data["t"] == "RESUMED"
        assert close_code is None
        session = session_manager.get_session(session_id)
        assert session.connection_id == resumer.connection_id

        # Duplicate attempt: refused as ALREADY_AUTHENTICATED, without moving
        # the session again, disconnecting its owner, or replaying anything.
        response_op, response_data, close_code = await opcode_handler.handle(
            resumer, GatewayOpcode.RESUME, payload
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        assert resumer.is_authenticated is True
        assert session_manager.get_session(session_id).connection_id == (
            resumer.connection_id
        )

    @pytest.mark.asyncio
    async def test_duplicate_resume_from_third_socket_takes_over_once(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        sample_identify_payload,
    ):
        """Repeated resumes leave exactly one counted slot and one owner."""
        origin = self._fresh_connection(session_manager, mock_websocket)
        await opcode_handler.handle(
            origin, GatewayOpcode.IDENTIFY, sample_identify_payload
        )
        session_id = origin.session_id
        payload = {
            "token": sample_identify_payload["token"],
            "session_id": session_id,
            "seq": 0,
        }

        second = self._fresh_connection(session_manager, mock_websocket)
        assert (await opcode_handler.handle(second, GatewayOpcode.RESUME, payload))[
            0
        ] == GatewayOpcode.DISPATCH
        third = self._fresh_connection(session_manager, mock_websocket)
        assert (await opcode_handler.handle(third, GatewayOpcode.RESUME, payload))[
            0
        ] == GatewayOpcode.DISPATCH

        session = session_manager.get_session(session_id)
        assert session.connection_id == third.connection_id
        # The superseded resumer was disconnected, and the user's counted
        # slots collapsed to the single latest socket.
        assert second.state == ConnectionState.DISCONNECTED
        assert session_manager._user_connections[12345] == {third.connection_id}

    @pytest.mark.asyncio
    async def test_resume_below_replay_window_is_invalid_not_partial(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        sample_identify_payload,
    ):
        """A cursor older than the replay window must not resume into a gap.

        The buffer keeps the newest 100 frames; a client whose cursor predates
        them has irrecoverably missed events. Answering RESUMED would replay a
        partial window and silently skip the rest, so the gateway must refuse
        with INVALID_SESSION (d: false) and let the client re-IDENTIFY.
        """
        origin = self._fresh_connection(session_manager, mock_websocket)
        session = session_manager.create_session(origin, 12345, 513)
        origin.set_identified(12345, session.session_id, 513)
        for n in range(1, 151):
            session_manager.record_event(
                session.session_id, {"op": 0, "t": "TEST", "s": n, "d": {}}
            )
        assert [event["s"] for event in session.replay_events] == list(range(51, 151))

        resumer = self._fresh_connection(session_manager, mock_websocket)
        response_op, response_data, close_code = await opcode_handler.handle(
            resumer,
            GatewayOpcode.RESUME,
            {
                "token": sample_identify_payload["token"],
                "session_id": session.session_id,
                "seq": 0,
            },
        )

        assert response_op == GatewayOpcode.INVALID_SESSION
        assert response_data == {"d": False}
        assert close_code is None
        assert resumer.is_authenticated is False
        # The old session was neither moved nor torn down by the refusal.
        assert session.connection_id == origin.connection_id
        assert session_manager.get_session(session.session_id) is session

        # RECOVERY: a fresh IDENTIFY on the same socket starts over.
        response_op, response_data, close_code = await opcode_handler.handle(
            resumer, GatewayOpcode.IDENTIFY, sample_identify_payload
        )
        assert response_op == GatewayOpcode.DISPATCH
        assert response_data["t"] == "READY"
        assert close_code is None

    @pytest.mark.asyncio
    async def test_resume_at_replay_window_edge_replays_complete_window(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        sample_identify_payload,
    ):
        """The oldest still-buffered cursor is served, not refused."""
        origin = self._fresh_connection(session_manager, mock_websocket)
        session = session_manager.create_session(origin, 12345, 513)
        origin.set_identified(12345, session.session_id, 513)
        for n in range(1, 151):
            session_manager.record_event(
                session.session_id, {"op": 0, "t": "TEST", "s": n, "d": {}}
            )

        resumer = self._fresh_connection(session_manager, mock_websocket)
        response_op, response_data, close_code = await opcode_handler.handle(
            resumer,
            GatewayOpcode.RESUME,
            {
                "token": sample_identify_payload["token"],
                "session_id": session.session_id,
                "seq": 50,
            },
        )

        assert response_op == GatewayOpcode.DISPATCH
        assert response_data["t"] == "RESUMED"
        assert close_code is None
        replayed = session_manager.get_replay_events(session.session_id, 50)
        assert [event["s"] for event in replayed] == list(range(51, 151))

    def test_replay_floor_survives_shared_snapshot_round_trip(self, session_manager):
        """A sibling worker hydrates the floor and reaches the same verdict."""
        session = Session(session_id="deadbeefdeadbeef", user_id=4242)
        for n in range(1, 151):
            session.add_replay_event({"s": n, "t": "TEST"})
        assert session.replay_floor == 50

        payload = session_manager._session_to_payload(session)
        assert payload["replay_floor"] == 50
        hydrated = session_manager._decode_shared_session(session.session_id, payload)

        assert hydrated is not None
        assert hydrated.replay_floor == 50
        assert hydrated.can_replay_from(50) is True
        assert hydrated.can_replay_from(49) is False

    def test_hydration_records_floor_for_sanitized_overflow(self):
        """Frames sanitize drops at construction also raise the floor."""
        session = Session(
            session_id="deadbeefdeadbeef",
            user_id=4242,
            replay_events=[{"s": n, "t": "TEST"} for n in range(1, 151)],
        )

        assert [event["s"] for event in session.replay_events] == list(range(51, 151))
        assert session.replay_floor == 50
        assert session.can_replay_from(50) is True
        assert session.can_replay_from(49) is False

    def test_merge_keeps_highest_replay_floor(self, session_manager):
        """A stale local copy cannot lower the floor the shared record set."""
        local = Session(session_id="deadbeefdeadbeef", user_id=4242, replay_floor=70)
        shared = Session(session_id="deadbeefdeadbeef", user_id=4242, replay_floor=10)

        merged = session_manager._merge_shared_session(local, shared)

        assert merged.replay_floor == 70
