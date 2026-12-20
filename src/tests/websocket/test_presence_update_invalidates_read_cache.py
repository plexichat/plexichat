"""Regression: a gateway presence change must drop the REST presence read cache.

``GET /users/{id}/presence`` memoizes its scrubbed body under
``presence_read_api:*`` for a few seconds. The REST mutation route drops that
namespace on every write (``_invalidate_presence_read_cache``), but the gateway
``PRESENCE_UPDATE`` handler -- the normal client path for switching to
``invisible`` -- did not. A viewer who polled just before the switch therefore
kept receiving the pre-invisible status (and custom status) until the TTL
lapsed, which is exactly the state invisible mode must hide.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

import src.api as api
from src.api.routes import presence as presence_routes
from src.api.routes.presence import _PRESENCE_READ_PREFIX, get_user_presence
from src.api.websocket.handlers.presence import PresenceHandler
from src.core.auth.models import AccountType, TokenInfo
from src.core.database.cache.operations import invalidate_pattern
from src.core.presence.models import Presence, UserStatus

VIEWER = 42
TARGET = 200


def _token(uid: int) -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=uid,
        user_id=uid,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username=f"user-{uid}",
        account_type=AccountType.USER,
    )


class _FakePresence:
    """Presence store shared by the REST read and the gateway write."""

    def __init__(self):
        self.status = UserStatus.ONLINE
        self.detail_calls: list = []

    def get_visible_presence(self, viewer_id: int, target_id: int) -> Presence:
        self.detail_calls.append((viewer_id, target_id))
        status = (
            UserStatus.OFFLINE if self.status == UserStatus.INVISIBLE else self.status
        )
        return Presence(
            user_id=target_id,
            status=status,
            custom_status=None,
            activity=None,
            last_seen=1234,
            updated_at=5678,
        )

    def set_status(self, user_id: int, status: UserStatus) -> Presence:
        self.status = status
        return Presence(user_id=user_id, status=status, last_seen=1234, updated_at=5678)

    def get_presence(self, user_id: int, use_cache: bool = True) -> Presence:
        return Presence(
            user_id=user_id, status=self.status, last_seen=1234, updated_at=5678
        )

    def set_custom_status(self, *args, **kwargs) -> None:
        return None

    def clear_custom_status(self, *args, **kwargs) -> None:
        return None


class _FakeRelationships:
    def get_friend_ids(self, viewer_id: int):
        return [TARGET]

    def get_all_shared_member_ids(self, viewer_id: int):
        return []


class _FakeServers:
    def get_all_shared_member_ids(self, viewer_id: int):
        return []


class _Conn:
    is_authenticated = True
    user_id = TARGET


@pytest.fixture(autouse=True)
def _clean_presence_cache():
    invalidate_pattern(f"{_PRESENCE_READ_PREFIX}:*")
    yield
    invalidate_pattern(f"{_PRESENCE_READ_PREFIX}:*")


@pytest.mark.asyncio
async def test_gateway_invisible_update_invalidates_cached_rest_read():
    fake_presence = _FakePresence()
    with (
        patch.object(api, "get_presence", return_value=fake_presence),
        patch.object(api, "get_relationships", return_value=_FakeRelationships()),
        patch.object(api, "get_servers", return_value=_FakeServers()),
    ):
        viewer = _token(VIEWER)

        # Warm the per-credential REST read cache while the target is online.
        first = get_user_presence(TARGET, current_user=viewer)
        assert first.status == "online"
        assert fake_presence.detail_calls == [(VIEWER, TARGET)]

        # The target switches to invisible over the gateway.
        handler = PresenceHandler(fake_presence)
        handler._dispatch_presence_to_friends = AsyncMock()
        await handler.handle_presence_update(_Conn(), {"status": "invisible"})

        # The warm body must be gone: a stale hit would still report online.
        after = get_user_presence(TARGET, current_user=viewer)

    assert after.status == "offline"
    assert after.custom_status is None
    assert fake_presence.detail_calls == [(VIEWER, TARGET), (VIEWER, TARGET)]
