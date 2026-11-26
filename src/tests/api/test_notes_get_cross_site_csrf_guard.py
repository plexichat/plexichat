"""Regression: the state-changing GET /@me/notes must reject cross-site calls.

``get_or_create_notes`` writes a channel row on first access. The cookie-CSRF
gate in AuthenticationMiddleware treats GET as a safe read, and the session
cookie is SameSite=Lax (sent on top-level cross-site navigations), so a hostile
page could create the victim's notes channel with a mere navigation. The handler
now denies the browser-set ``Sec-Fetch-Site: cross-site`` value.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.routes.users.channel import ChannelMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _request(**headers):
    return SimpleNamespace(headers=headers)


@pytest.mark.parametrize(
    "value, expected",
    [
        ("cross-site", True),
        ("CROSS-SITE", True),
        ("same-origin", False),
        ("same-site", False),
        ("none", False),
        (None, False),
    ],
)
def test_cross_site_fetch_marker_is_a_scalar_deny(value, expected):
    headers = {} if value is None else {"sec-fetch-site": value}
    result = ChannelMixin._cross_site_state_change_blocked(_request(**headers))
    assert result is expected


def test_no_request_object_is_not_cross_site():
    assert ChannelMixin._cross_site_state_change_blocked(None) is False


def test_cross_site_notes_get_is_rejected_before_any_write():
    messaging = MagicMock()
    with patch(
        "src.api.routes.users.channel.api.get_messaging", return_value=messaging
    ):
        with pytest.raises(HTTPException) as exc:
            asyncio.run(
                ChannelMixin().get_notes_channel(
                    request=_request(**{"sec-fetch-site": "cross-site"}),
                    current_user=SimpleNamespace(user_id=42),
                )
            )
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403
    messaging.get_or_create_notes.assert_not_called()


def test_same_origin_notes_get_still_creates_channel():
    channel = SimpleNamespace(
        id=1, last_message_id=2, last_message_at=None, name="Personal Notes"
    )
    messaging = MagicMock()
    messaging.get_or_create_notes.return_value = channel
    with patch(
        "src.api.routes.users.channel.api.get_messaging", return_value=messaging
    ):
        result = asyncio.run(
            ChannelMixin().get_notes_channel(
                request=_request(**{"sec-fetch-site": "same-origin"}),
                current_user=SimpleNamespace(user_id=42),
            )
        )
    messaging.get_or_create_notes.assert_called_once_with(42)
    assert int(result.id) == 1
