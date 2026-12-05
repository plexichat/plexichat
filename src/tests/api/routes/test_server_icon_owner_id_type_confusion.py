"""Regression: server-icon owner gate must not be bypassed by id type confusion.

``upload_server_icon`` / ``delete_server_icon`` derive owner authority from a
loose ``server.owner_id == current_user.user_id`` comparison. ``owner_id`` is
projected straight from the authoritative ``srv_servers`` row with no cast. A
malformed-but-coercible value that compares equal to a non-owner's id (``7.0``
for actor 7, ``True`` for actor 1) makes ``is_owner`` true, so a member without
``server.manage`` can upload or delete the server icon.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.routes.avatars import delete_server_icon, upload_server_icon

SID = "9"


def _bad_file():
    return SimpleNamespace(
        content_type="text/plain", read=AsyncMock(return_value=b"not-an-image")
    )


def _fake_servers(owner_id):
    servers = MagicMock()
    servers.get_server.return_value = SimpleNamespace(owner_id=owner_id)
    # No membership-derived permission: the only way through the gate is
    # being (mistakenly) treated as the owner.
    servers.get_member.return_value = None
    servers.has_permission.return_value = False
    return servers


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["upload", "delete"])
@pytest.mark.parametrize("owner_id,actor_id", [(7.0, 7), (True, 1)])
async def test_malformed_owner_row_cannot_grant_icon_write(route, owner_id, actor_id):
    avatars = MagicMock()
    avatars.delete_server_icon.return_value = True
    servers = _fake_servers(owner_id)
    with (
        patch("src.api.get_avatars", return_value=avatars),
        patch("src.api.get_servers", return_value=servers),
    ):
        with pytest.raises(HTTPException) as ei:
            if route == "upload":
                await upload_server_icon(
                    SID, _bad_file(), SimpleNamespace(user_id=actor_id)
                )
            else:
                await delete_server_icon(SID, SimpleNamespace(user_id=actor_id))
    assert ei.value.status_code == 403
    if route == "upload":
        avatars.upload_server_icon.assert_not_called()
    else:
        avatars.delete_server_icon.assert_not_called()


@pytest.mark.asyncio
async def test_genuine_int_owner_still_passes_icon_upload_gate():
    avatars = MagicMock()
    servers = _fake_servers(7)
    with (
        patch("src.api.get_avatars", return_value=avatars),
        patch("src.api.get_servers", return_value=servers),
    ):
        with pytest.raises(HTTPException) as ei:
            await upload_server_icon(SID, _bad_file(), SimpleNamespace(user_id=7))
    # Passed the owner gate; rejected later for the deliberately bad payload.
    assert ei.value.status_code == 400


@pytest.mark.asyncio
async def test_genuine_int_owner_still_deletes_icon():
    avatars = MagicMock()
    avatars.delete_server_icon.return_value = True
    servers = _fake_servers(7)
    with (
        patch("src.api.get_avatars", return_value=avatars),
        patch("src.api.get_servers", return_value=servers),
    ):
        await delete_server_icon(SID, SimpleNamespace(user_id=7))
    avatars.delete_server_icon.assert_called_once()
