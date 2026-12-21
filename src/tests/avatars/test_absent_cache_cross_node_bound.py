"""Cross-node coherence of the avatar/icon ETag lookup caches.

The route-level checksum and negative ("absent") lookup caches are
process-local: a peer node's upload/delete evicts only its own copy (plus the
shared Valkey checksum), so this node's copies are the cross-node staleness
window. The route used to re-prime the absent verdict on every request, which
restarted its TTL on each hit: for a hot user/server the negative verdict
never expired and a peer's first upload was never observed. These tests pin
that a hit does not extend the verdict's life and that the window is the same
30s bound every other media cache uses.
"""

from __future__ import annotations

import base64
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import MagicMock, patch

import pytest

import src.api as api
from src.api.routes import avatars as avatar_routes
from src.api.routes.avatars import get_server_icon, get_user_avatar
from src.api.routes.avatars.storage import _BoundedChecksumCache
from src.core.media._file_meta_cache import DEFAULT_FILE_META_CACHE_TTL_SECONDS

UID = 555111
SID = 555222
SVG = '<svg width="128" height="128"></svg>'

# 1x1 transparent PNG.
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
)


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


def _age(cache: _BoundedChecksumCache, key: int, seconds: float) -> None:
    """Move one entry's timestamp ``seconds`` into the past (no clock patch)."""
    value, ts = cache._data[key]
    cache._data[key] = (value, ts - seconds)


def _request():
    return SimpleNamespace(headers={})


def test_checksum_cache_ttl_is_the_media_cross_node_window():
    assert avatar_routes._CHECKSUM_CACHE_TTL_SEC == DEFAULT_FILE_META_CACHE_TTL_SECONDS
    assert DEFAULT_FILE_META_CACHE_TTL_SECONDS == 30.0


@pytest.mark.asyncio
async def test_absent_avatar_hit_does_not_extend_the_verdict():
    fake_avatars = MagicMock()
    fake_avatars.get_user_avatar_checksum.return_value = None
    fake_avatars.get_user_avatar_data.return_value = None
    with (
        patch.object(api, "get_avatars", return_value=fake_avatars),
        patch.object(api, "get_auth", return_value=None),
        patch("src.core.avatars.generate_default_svg", return_value=SVG),
    ):
        await get_user_avatar(cast(Any, UID), _request())
        before = avatar_routes._avatar_absent_cache._data[UID][1]

        await get_user_avatar(cast(Any, UID), _request())
        after = avatar_routes._avatar_absent_cache._data[UID][1]

    assert after == before, "a negative-lookup hit must not restart its TTL"
    assert fake_avatars.get_user_avatar_checksum.call_count == 1


@pytest.mark.asyncio
async def test_peer_avatar_upload_is_observed_within_one_ttl():
    """Without any local invalidation, a peer's upload appears after one TTL."""
    fake_avatars = MagicMock()
    fake_avatars.get_user_avatar_checksum.return_value = None
    fake_avatars.get_user_avatar_data.return_value = None
    with (
        patch.object(api, "get_avatars", return_value=fake_avatars),
        patch.object(api, "get_auth", return_value=None),
        patch("src.core.avatars.generate_default_svg", return_value=SVG),
    ):
        first = await get_user_avatar(cast(Any, UID), _request())
        assert first.body == SVG.encode()

        # Peer node uploads: this node's cache is NOT invalidated, but the
        # manager (shared checksum/DB) now answers with the new avatar.
        fake_avatars.get_user_avatar_checksum.return_value = "peer-checksum"
        fake_avatars.get_user_avatar_data.return_value = (
            PNG,
            "image/png",
            "peer-checksum",
        )

        # Inside the window the stale verdict is served (the accepted bound).
        within = await get_user_avatar(cast(Any, UID), _request())
        assert within.body == SVG.encode()

        _age(
            avatar_routes._avatar_absent_cache,
            UID,
            DEFAULT_FILE_META_CACHE_TTL_SECONDS + 1.0,
        )
        after = await get_user_avatar(cast(Any, UID), _request())

    assert after.body == PNG
    assert after.headers["etag"] == '"peer-checksum"'
    assert fake_avatars.get_user_avatar_checksum.call_count == 2


@pytest.mark.asyncio
async def test_absent_server_icon_hit_does_not_extend_the_verdict():
    fake_avatars = MagicMock()
    fake_avatars.get_server_icon_checksum.return_value = None
    fake_avatars.get_server_icon_data.return_value = None
    db = MagicMock()
    db.fetch_one.return_value = {"name": "Rocket League"}
    with (
        patch.object(api, "get_avatars", return_value=fake_avatars),
        patch.object(api, "get_db", return_value=db),
        patch("src.core.avatars.generate_default_svg", return_value=SVG),
    ):
        await get_server_icon(cast(Any, SID), _request())
        before = avatar_routes._icon_absent_cache._data[SID][1]

        await get_server_icon(cast(Any, SID), _request())
        after = avatar_routes._icon_absent_cache._data[SID][1]

    assert after == before, "a negative-lookup hit must not restart its TTL"
    assert fake_avatars.get_server_icon_checksum.call_count == 1
