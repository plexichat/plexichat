"""304 revalidations must repeat the ETag and the no-store policy of the 200.

The avatar and icon handlers serve user-controlled bytes that may embed
credential material, so their 200 responses are ``Cache-Control: no-store``
with the representation's ETag. A revalidation answered with a bare 304 left
any previously stored policy (and its freshness) in place, so a cache could
keep replaying the private body; RFC 9110 also requires the validator the 200
would have sent. Every branch that can answer 304 is pinned here.
"""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import MagicMock, patch

import pytest

import src.api as api
from src.api.routes import avatars as avatar_routes
from src.api.routes.avatars import get_server_icon, get_user_avatar

UID = 730461
SID = 730462
CHECKSUM = "abc123def456"
SVG = '<svg width="128" height="128"></svg>'


@pytest.fixture(autouse=True)
def _clear_caches():
    for cache in (
        avatar_routes._avatar_checksum_cache,
        avatar_routes._avatar_absent_cache,
        avatar_routes._user_initials_cache,
        avatar_routes._icon_checksum_cache,
        avatar_routes._icon_absent_cache,
        avatar_routes._server_initials_cache,
        avatar_routes._default_svg_cache,
        avatar_routes._user_payload_cache,
        avatar_routes._icon_payload_cache,
    ):
        cache.clear()
    yield


def _request(if_none_match: str) -> SimpleNamespace:
    return SimpleNamespace(headers={"If-None-Match": if_none_match})


def _assert_revalidation_policy(response: Any, etag: str) -> None:
    assert response.status_code == 304
    assert response.headers["etag"] == etag
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.asyncio
async def test_user_avatar_checksum_revalidation_keeps_policy():
    fake_avatars = MagicMock()
    fake_avatars.get_user_avatar_checksum.return_value = CHECKSUM
    with patch.object(api, "get_avatars", return_value=fake_avatars):
        response = await get_user_avatar(
            cast(Any, UID), cast(Any, _request(f'"{CHECKSUM}"'))
        )

    _assert_revalidation_policy(response, f'"{CHECKSUM}"')


@pytest.mark.asyncio
async def test_user_default_avatar_revalidation_keeps_policy():
    fake_avatars = MagicMock()
    fake_avatars.get_user_avatar_checksum.return_value = None
    fake_avatars.get_user_avatar_data.return_value = None
    svg_etag = hashlib.sha256(SVG.encode()).hexdigest()
    with (
        patch.object(api, "get_avatars", return_value=fake_avatars),
        patch.object(api, "get_auth", return_value=None),
        patch("src.core.avatars.generate_default_svg", return_value=SVG),
    ):
        response = await get_user_avatar(
            cast(Any, UID), cast(Any, _request(f'"{svg_etag}"'))
        )

    _assert_revalidation_policy(response, f'"{svg_etag}"')


@pytest.mark.asyncio
async def test_server_icon_checksum_revalidation_keeps_policy():
    fake_avatars = MagicMock()
    fake_avatars.get_server_icon_checksum.return_value = CHECKSUM
    with patch.object(api, "get_avatars", return_value=fake_avatars):
        response = await get_server_icon(
            cast(Any, SID), cast(Any, _request(f'"{CHECKSUM}"'))
        )

    _assert_revalidation_policy(response, f'"{CHECKSUM}"')


@pytest.mark.asyncio
async def test_server_default_icon_revalidation_keeps_policy():
    fake_avatars = MagicMock()
    fake_avatars.get_server_icon_checksum.return_value = None
    fake_avatars.get_server_icon_data.return_value = None
    db = MagicMock()
    db.fetch_one.return_value = {"name": "Rocket League"}
    svg_etag = hashlib.sha256(SVG.encode()).hexdigest()
    with (
        patch.object(api, "get_avatars", return_value=fake_avatars),
        patch.object(api, "get_db", return_value=db),
        patch("src.core.avatars.generate_default_svg", return_value=SVG),
    ):
        response = await get_server_icon(
            cast(Any, SID), cast(Any, _request(f'"{svg_etag}"'))
        )

    _assert_revalidation_policy(response, f'"{svg_etag}"')
