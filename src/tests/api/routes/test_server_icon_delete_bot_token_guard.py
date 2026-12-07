"""A bot token must not delete a server icon through its owner's authority.

``DELETE /avatars/servers/{server_id}`` authorizes with
``current_user.user_id``. A bot token carries its human owner's ``user_id``
(the bot account id lives in ``account_id``), so without an explicit
``require_user_token`` rejection a narrow-scope bot credential wields the
owner's ``server.manage``/ownership to delete a server icon. Its sibling
``POST /avatars/servers/{server_id}`` (upload) already rejects bot tokens.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.routes.avatars import delete_server_icon

SID = "9"


def _fake_servers(owner_id=7):
    servers = MagicMock()
    servers.get_server.return_value = SimpleNamespace(owner_id=owner_id)
    servers.get_member.return_value = None
    servers.has_permission.return_value = False
    return servers


@pytest.mark.asyncio
async def test_bot_token_cannot_delete_server_icon():
    avatars = MagicMock()
    avatars.delete_server_icon.return_value = True
    with (
        patch("src.api.get_avatars", return_value=avatars),
        patch("src.api.get_servers", return_value=_fake_servers()),
    ):
        with pytest.raises(HTTPException) as ei:
            await delete_server_icon(SID, SimpleNamespace(user_id=7, token_type="bot"))
    assert ei.value.status_code == 403
    avatars.delete_server_icon.assert_not_called()


@pytest.mark.asyncio
async def test_user_token_still_deletes_server_icon():
    avatars = MagicMock()
    avatars.delete_server_icon.return_value = True
    with (
        patch("src.api.get_avatars", return_value=avatars),
        patch("src.api.get_servers", return_value=_fake_servers()),
    ):
        response = await delete_server_icon(
            SID, SimpleNamespace(user_id=7, token_type="user")
        )
    assert response.success is True
    avatars.delete_server_icon.assert_called_once()
