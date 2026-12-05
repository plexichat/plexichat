"""PERF: the pins route threads its page ``limit`` into the storage read.

The route caps its response at ``limit`` (default 100, max 200) and then
sliced ``messages[:limit]`` in Python, but neither call site passed the limit
down: the messaging wrapper had no ``limit`` parameter, so every request
fetched and hydrated the repository's 200-row ceiling (``LIMIT 200`` plus one
``row_to_model`` per row in the pin service) only to discard the surplus. A
``limit=1`` request paid for 200 hydrated pins.

The repository read is already ``ORDER BY pinned_at DESC LIMIT ?``, so
threading the route limit through returns the identical prefix the Python
slice produced, without fetching or hydrating the discarded rows. The route
slice stays as a defensive no-op. These tests pin both route branches and
the wrapper forwarding (explicit limit and the historical 200 default).
"""

from types import SimpleNamespace

import pytest

import src.core.messaging as messaging_pkg
from src.api.middleware.authentication import TokenInfo
from src.api.routes.messages import messages_list as route
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType

VIEWER_ID = 4242
CHANNEL_ID = 9000
CONVERSATION_ID = 777


def _viewer():
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=SnowflakeID(str(VIEWER_ID)),
        user_id=SnowflakeID(str(VIEWER_ID)),
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="viewer",
        account_type=AccountType.USER,
    )


class _RecordingMessaging:
    def __init__(self):
        self.calls = []

    def get_pinned_messages(self, user_id, conversation_id, limit=200):
        self.calls.append((int(user_id), int(conversation_id), int(limit)))
        return []


def _wire(monkeypatch, messaging, channel):
    monkeypatch.setattr(route.api, "get_db", lambda: None)
    monkeypatch.setattr(route.api, "get_messaging", lambda: messaging)

    class _Servers:
        def get_channel(self, channel_id, user_id):
            return channel

    monkeypatch.setattr(route.api, "get_servers", lambda: _Servers())
    monkeypatch.setattr(route.api, "get_auth", lambda: None)
    monkeypatch.setattr(route.api, "get_media", lambda: object())
    monkeypatch.setattr(route.api, "get_embeds", lambda: object())
    monkeypatch.setattr(route.api, "get_polls", lambda: object())


@pytest.mark.asyncio
async def test_dm_pins_branch_threads_route_limit(monkeypatch):
    messaging = _RecordingMessaging()
    # No server channel: the DM fallback branch keys the read by the URL id.
    _wire(monkeypatch, messaging, channel=None)

    result = await route.get_pinned_messages.__wrapped__(
        channel_id=str(CHANNEL_ID), limit=7, current_user=_viewer()
    )

    assert result == []
    assert messaging.calls == [(VIEWER_ID, CHANNEL_ID, 7)]


@pytest.mark.asyncio
async def test_server_channel_pins_branch_threads_route_limit(monkeypatch):
    messaging = _RecordingMessaging()
    channel = SimpleNamespace(conversation_id=CONVERSATION_ID)
    _wire(monkeypatch, messaging, channel=channel)

    result = await route.get_pinned_messages.__wrapped__(
        channel_id=str(CHANNEL_ID), limit=3, current_user=_viewer()
    )

    assert result == []
    assert messaging.calls == [(VIEWER_ID, CONVERSATION_ID, 3)]


def test_messaging_wrapper_threads_limit_and_keeps_default(monkeypatch):
    calls = []

    class _Manager:
        def get_pinned_messages(self, user_id, conversation_id, limit=200):
            calls.append((user_id, conversation_id, limit))
            return ["pin"]

    monkeypatch.setattr(messaging_pkg, "_get_manager", lambda: _Manager())

    assert messaging_pkg.get_pinned_messages(VIEWER_ID, CHANNEL_ID, limit=9) == ["pin"]
    assert messaging_pkg.get_pinned_messages(VIEWER_ID, CHANNEL_ID) == ["pin"]
    assert calls == [
        (VIEWER_ID, CHANNEL_ID, 9),
        (VIEWER_ID, CHANNEL_ID, 200),
    ]
