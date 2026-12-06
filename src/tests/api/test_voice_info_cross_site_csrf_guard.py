"""Regression: the voice-info GET must reject cross-site calls before minting
a media token.

``GET /voice/channels/{channel_id}/info`` calls
``signaling.get_voice_server_info(user_id, channel_id)``, which mints a
media-plane bearer token and persists it in ``_media_tokens`` (plus registry
prune). The cookie-CSRF gate treats GET as a safe read and the session cookie
is SameSite=Lax (still sent on top-level cross-site navigations), so a hostile
page could force a token mint with a mere navigation. The handler now denies
the browser-set ``Sec-Fetch-Site: cross-site`` value before touching storage.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from src.api.routes.voice import (
    _cross_site_state_change_blocked,
    get_voice_channel_info,
)

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _request(**headers):
    return SimpleNamespace(headers=headers)


@pytest.mark.parametrize(
    "value, expected",
    [
        ("cross-site", True),
        ("CROSS-SITE", True),
        (" cross-site ", True),
        ("same-origin", False),
        ("same-site", False),
        ("none", False),
        (None, False),
    ],
)
def test_cross_site_fetch_marker_is_a_scalar_deny(value, expected):
    headers = {} if value is None else {"sec-fetch-site": value}
    result = _cross_site_state_change_blocked(_request(**headers))
    assert result is expected


def test_no_request_object_is_not_cross_site():
    assert _cross_site_state_change_blocked(None) is False


def test_cross_site_voice_info_get_rejected_before_token_mint():
    with patch("src.core.voice.signaling.get_voice_server_info") as get_info:
        with pytest.raises(HTTPException) as exc:
            asyncio.run(
                get_voice_channel_info(
                    channel_id=str(1 << 32),
                    request=_request(**{"sec-fetch-site": "cross-site"}),
                    current_user=SimpleNamespace(user_id=42),
                )
            )
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403
    get_info.assert_not_called()
