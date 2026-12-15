"""Late full-bind / disconnect windows after the binding adjudication.

The IDENTIFY and RESUME handlers re-check socket freshness right after
the awaited token verify, but two synchronous adjudication calls still
run between that re-check and the bind: ``can_user_connect`` (IDENTIFY
cap check) and ``can_resume_session`` (RESUME eligibility). An
auth-only rebind in those windows is deliberately tolerated -- the
snapshot threading in ``create_session``/``resume_session`` records this
attempt's verdict over it. A *full* concurrent bind (identity + gateway
session set) or a disconnect (heartbeat monitor) in the same window is
different: proceeding would ``set_identified`` over the winner's
identity, orphaning its session while its socket silently becomes this
attempt's, or resurrect a dead socket to READY. Both handlers must
re-validate freshness after those adjudication calls and refuse,
leaving a winner's bind untouched (the conditional clear is a no-op
once identity is set).
"""

import pytest

from src.api.websocket.connection import Connection, ConnectionState
from src.api.websocket.opcodes import GatewayCloseCode, GatewayOpcode


class TestIdentifyLateBindAfterCapCheck:
    @pytest.mark.asyncio
    async def test_identify_refuses_winner_full_bind_during_cap_check(
        self,
        opcode_handler,
        session_manager,
        connection,
        sample_identify_payload,
    ):
        original_can_connect = session_manager.can_user_connect

        def _winner_binds_during_cap_check(user_id):
            connection.auth_session_id = "concurrent-auth-session"
            connection.set_identified(99999, "winner-session", 513)
            return original_can_connect(user_id)

        session_manager.can_user_connect = _winner_binds_during_cap_check

        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        # The winner's identity and binding survive: no clobber, and this
        # attempt created no gateway session of its own.
        assert connection.user_id == 99999
        assert connection.session_id == "winner-session"
        assert connection.auth_session_id == "concurrent-auth-session"
        assert session_manager.get_session("winner-session") is None

    @pytest.mark.asyncio
    async def test_identify_refuses_disconnect_during_cap_check(
        self,
        opcode_handler,
        session_manager,
        connection,
        sample_identify_payload,
    ):
        original_can_connect = session_manager.can_user_connect

        def _disconnect_during_cap_check(user_id):
            connection.set_disconnected()
            return original_can_connect(user_id)

        session_manager.can_user_connect = _disconnect_during_cap_check

        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.IDENTIFY,
            sample_identify_payload,
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        # Dead socket is not resurrected and carries no leftover binding.
        assert connection.state == ConnectionState.DISCONNECTED
        assert connection.user_id is None
        assert connection.session_id is None
        assert connection.auth_session_id is None


class TestResumeLateBindAfterEligibilityCheck:
    async def _unbound_session_id(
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
        mock_auth_module.verify_token.return_value.session_id = None
        await opcode_handler.handle(
            conn1, GatewayOpcode.IDENTIFY, sample_identify_payload
        )
        assert conn1.session_id is not None
        return conn1, conn1.session_id

    @pytest.mark.asyncio
    async def test_resume_refuses_winner_full_bind_during_can_resume(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        mock_auth_module,
        sample_identify_payload,
    ):
        conn1, session_id = await self._unbound_session_id(
            opcode_handler,
            session_manager,
            mock_websocket,
            mock_auth_module,
            sample_identify_payload,
        )

        conn2 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn2)
        mock_auth_module.verify_token.return_value.session_id = "auth-session"

        original_can_resume = session_manager.can_resume_session

        def _winner_binds_during_can_resume(*args, **kwargs):
            verdict = original_can_resume(*args, **kwargs)
            conn2.auth_session_id = "concurrent-auth-session"
            conn2.set_identified(99999, "winner-session", 513)
            return verdict

        session_manager.can_resume_session = _winner_binds_during_can_resume

        response_op, response_data, close_code = await opcode_handler.handle(
            conn2,
            GatewayOpcode.RESUME,
            {"token": "test_token", "session_id": session_id, "seq": 0},
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        assert conn2.user_id == 99999
        assert conn2.session_id == "winner-session"
        assert conn2.auth_session_id == "concurrent-auth-session"
        # The target session was not taken over.
        resumed = session_manager.get_session(session_id)
        assert resumed is not None
        assert resumed.connection_id == conn1.connection_id

    @pytest.mark.asyncio
    async def test_resume_refuses_disconnect_during_can_resume(
        self,
        opcode_handler,
        session_manager,
        mock_websocket,
        mock_auth_module,
        sample_identify_payload,
    ):
        conn1, session_id = await self._unbound_session_id(
            opcode_handler,
            session_manager,
            mock_websocket,
            mock_auth_module,
            sample_identify_payload,
        )

        conn2 = Connection(
            websocket=mock_websocket,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn2)
        mock_auth_module.verify_token.return_value.session_id = "auth-session"

        original_can_resume = session_manager.can_resume_session

        def _disconnect_during_can_resume(*args, **kwargs):
            verdict = original_can_resume(*args, **kwargs)
            conn2.set_disconnected()
            return verdict

        session_manager.can_resume_session = _disconnect_during_can_resume

        response_op, response_data, close_code = await opcode_handler.handle(
            conn2,
            GatewayOpcode.RESUME,
            {"token": "test_token", "session_id": session_id, "seq": 0},
        )

        assert response_op is None
        assert response_data is None
        assert close_code == GatewayCloseCode.ALREADY_AUTHENTICATED
        assert conn2.state == ConnectionState.DISCONNECTED
        assert conn2.user_id is None
        assert conn2.session_id is None
        assert conn2.auth_session_id is None
        resumed = session_manager.get_session(session_id)
        assert resumed is not None
        assert resumed.connection_id == conn1.connection_id
