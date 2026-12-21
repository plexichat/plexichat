"""A warm payload must not restart the checksum ETag cache's TTL.

The route-level checksum caches are process-local: a peer node's upload or
delete evicts only its own copies (plus the shared Valkey checksum), so their
TTL is the entire cross-node staleness window for the ``If-None-Match`` fast
path. Serving a resolved avatar used to re-prime the checksum entry on every
request -- including hits on the resolved-payload cache -- which restarted
that TTL indefinitely for a hot user/server. A conditional request could then
keep revalidating against a pre-upload ETag long after the payload entry it
was derived from had expired. Only a genuine miss may prime the verdict.
"""

from __future__ import annotations

import base64
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import MagicMock, patch

import pytest

import src.api as api
from src.api.routes import avatars as avatar_routes
from src.api.routes.avatars import get_user_avatar

UID = 555333
# 1x1 transparent PNG.
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
)
CHECKSUM = "cksum-warm"


@pytest.fixture(autouse=True)
def _clear_caches():
    for cache in (
        avatar_routes._avatar_checksum_cache,
        avatar_routes._avatar_absent_cache,
        avatar_routes._user_initials_cache,
        avatar_routes._user_payload_cache,
        avatar_routes._default_svg_cache,
    ):
        cache.clear()
    yield
    for cache in (
        avatar_routes._avatar_checksum_cache,
        avatar_routes._avatar_absent_cache,
        avatar_routes._user_initials_cache,
        avatar_routes._user_payload_cache,
        avatar_routes._default_svg_cache,
    ):
        cache.clear()


def _request():
    return SimpleNamespace(headers={})


def _age(cache, key: int, seconds: float) -> float:
    """Move one entry's timestamp ``seconds`` into the past; return it."""
    value, ts = cache._data[key]
    aged = ts - seconds
    cache._data[key] = (value, aged)
    return aged


@pytest.mark.asyncio
async def test_warm_payload_does_not_reprime_the_checksum_ttl():
    fake_avatars = MagicMock()
    fake_avatars.get_user_avatar_checksum.return_value = CHECKSUM
    fake_avatars.get_user_avatar_data.return_value = (PNG, "image/png", CHECKSUM)
    with (
        patch.object(api, "get_avatars", return_value=fake_avatars),
        patch.object(api, "get_auth", return_value=None),
    ):
        first = await get_user_avatar(cast(Any, UID), _request())
        assert first.body == PNG

        # Leave the checksum entry warm but close to its deadline, then serve
        # the exact same avatar again: this second request is a hit on BOTH
        # the checksum and the resolved-payload cache.
        aged = _age(avatar_routes._avatar_checksum_cache, UID, 20.0)
        second = await get_user_avatar(cast(Any, UID), _request())
        assert second.body == PNG

    reprimed = avatar_routes._avatar_checksum_cache._data[UID][1]
    assert reprimed == aged, (
        "serving a warm payload restarted the checksum TTL, so a hot "
        "avatar's ETag verdict never expires cross-node"
    )
    assert fake_avatars.get_user_avatar_checksum.call_count == 1
    assert fake_avatars.get_user_avatar_data.call_count == 1
