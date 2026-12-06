"""Focused regression: READY enrichment runs concurrently with unchanged results."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from src.api.websocket.handlers.connection import ConnectionHandler


def _build_handler(user, status, servers):
    auth = Mock()
    auth.get_user.return_value = user
    presence = Mock()
    presence.get_status.return_value = status
    servers_mod = Mock()
    servers_mod.get_servers.return_value = servers
    handler = ConnectionHandler(
        session_manager=Mock(),
        auth_module=auth,
        presence_module=presence,
        servers_module=servers_mod,
    )
    return handler, auth, presence, servers_mod


@pytest.mark.asyncio
async def test_ready_payload_runs_all_independent_reads_and_preserves_results():
    handler, auth, presence, servers_mod = _build_handler(
        SimpleNamespace(id=42, username="alice"),
        SimpleNamespace(value="dnd"),
        [
            SimpleNamespace(id=7, name="Guild Seven"),
            SimpleNamespace(id=8, name="Guild Eight"),
        ],
    )

    ready = await handler._build_ready_payload(
        42, "sess-abc", status_memo=None, token_info=None
    )

    assert auth.get_user.call_count == 1
    assert presence.get_status.call_count == 1
    assert servers_mod.get_servers.call_count == 1
    assert ready["v"] == 10
    assert ready["session_id"] == "sess-abc"
    assert ready["user"]["id"] == "42"
    assert ready["user"]["username"] == "alice"
    assert ready["user"]["discriminator"] == "0"
    assert ready["user"]["avatar"] is None
    assert ready["user"]["bot"] is False
    assert ready["user"]["presence"]["status"] == "dnd"
    assert len(ready["guilds"]) == 2
    assert ready["guilds"][0]["id"] == "7"
    assert ready["guilds"][0]["name"] == "Guild Seven"
    assert ready["guilds"][1]["id"] == "8"
    assert ready["guilds"][1]["unavailable"] is False
    assert ready["application"] == {"id": "42", "flags": 0}


@pytest.mark.asyncio
async def test_ready_payload_failure_fallbacks_stay_per_field_and_authz_unchanged():
    auth = Mock()
    auth.get_user.side_effect = RuntimeError("user store down")
    presence = Mock()
    presence.get_status.side_effect = RuntimeError("presence store down")
    servers_mod = Mock()
    servers_mod.get_servers.side_effect = RuntimeError("server store down")
    handler = ConnectionHandler(
        session_manager=Mock(),
        auth_module=auth,
        presence_module=presence,
        servers_module=servers_mod,
    )

    # A verified username must still short-circuit the user-row read: the
    # identity comes from the already-verified token, not from enrichment.
    ready = await handler._build_ready_payload(
        42,
        "sess-xyz",
        status_memo=None,
        token_info=SimpleNamespace(username="verified-name"),
    )

    assert auth.get_user.call_count == 0
    assert presence.get_status.call_count == 1
    assert servers_mod.get_servers.call_count == 1
    assert ready["user"]["id"] == "42"
    assert ready["user"]["username"] == "verified-name"
    assert ready["user"]["presence"]["status"] == "online"
    assert ready["guilds"] == []
    assert ready["session_id"] == "sess-xyz"
    assert ready["application"]["id"] == "42"
