"""IDENTIFY reuses the verified TokenInfo instead of reloading the user row.

Token verification already reads the user row and returns its ``username`` in
``TokenInfo``. The READY payload used to discard that verdict and call
``auth.get_user`` again for the very same user, paying a second user-row read
on every connection. This test pins that the verified value is reused with the
correct value, while ticket verification stays single-use.
"""

from unittest.mock import Mock

import pytest

from src.api.websocket.connection import Connection
from src.api.websocket.handlers.connection import ConnectionHandler
from src.api.websocket.opcodes import GatewayOpcode
from src.core.auth.models import AccountType, TokenInfo
from src.core.presence.models import UserStatus


@pytest.mark.asyncio
async def test_identify_reuses_verified_username_without_user_row_reload(
    monkeypatch, session_manager, mock_websocket, sample_identify_payload
):
    import src.api.routes.presence as presence_route

    monkeypatch.setattr(
        presence_route, "_get_presence_targets", lambda user_id: [], raising=True
    )

    auth = Mock()
    verified = TokenInfo(
        valid=True,
        token_type="user",
        account_id=777,
        user_id=777,
        session_id="auth-session",
        permissions={},
        rate_limit_tier="free",
        expires_at=None,
        username="verified-name",
        account_type=AccountType.USER,
    )
    auth.verify_token.return_value = verified
    # A second user-row read would surface a different name; the READY payload
    # must reflect the credential that was actually verified.
    auth.get_user.return_value = Mock(username="stale-name")

    presence = Mock()
    presence.get_status.return_value = UserStatus.ONLINE
    presence.get_presence.return_value = None

    handler = ConnectionHandler(
        session_manager=session_manager,
        auth_module=auth,
        presence_module=presence,
        servers_module=Mock(get_servers=Mock(return_value=[])),
    )
    conn = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(conn)

    op, data, close = await handler.handle_identify(conn, sample_identify_payload)

    assert close is None
    assert op == GatewayOpcode.DISPATCH
    assert data["t"] == "READY"
    # Ticket verified exactly once (single-use preserved); no user-row reload.
    assert auth.verify_token.call_count == 1
    assert auth.get_user.call_count == 0
    assert data["d"]["user"]["username"] == "verified-name"
