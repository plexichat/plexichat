"""A gateway socket must not emit typing into a channel it cannot view.

``PresenceHandler.handle_typing_start`` resolves its audience through
``_get_channel_recipients``. For a server channel the sender cannot view,
``servers.get_channel(channel_id, user_id)`` returns ``None``; the helper then
silently falls through to its DM branch and calls
``messaging.get_participants(user_id, channel_id)``. That API is gated by
``is_participant``, which grants every member of the channel's server for a
linked server conversation -- it is NOT a ``channels.view`` grant. The result
is a TYPING_START fan-out to the channel's other members even though the acting
socket has just lost view permission. The REST typing route already probes
``channel_exists`` to fail closed in exactly this situation; the socket path
must do the same.
"""

from types import SimpleNamespace

import pytest

import src.api as api
import src.api.websocket as ws_mod
from src.api.websocket.handlers import presence as hp
from src.api.websocket.handlers.presence import PresenceHandler

ACTOR = 1
VIEWER = 2
CHANNEL = 500
GUILD = 100


class _Servers:
    def __init__(self, viewable: bool, exists: bool = True) -> None:
        self.viewable = viewable
        self.exists = exists

    def get_channel(self, channel_id, user_id):
        return SimpleNamespace(server_id=GUILD) if self.viewable else None

    def channel_exists(self, channel_id):
        # Membership-agnostic: a revoked viewer still sees the channel row.
        return self.exists

    def get_member_user_ids(self, server_id, exclude_user_id=None):
        ids = [ACTOR, VIEWER]
        if exclude_user_id is not None:
            ids = [i for i in ids if i != exclude_user_id]
        return ids

    def has_permission(self, user_id, server_id, perm, channel_id):
        return user_id == self.viewer_id if hasattr(self, "viewer_id") else True


class _Messaging:
    """Stands in for a linked server conversation: membership, not view."""

    def get_participants(self, user_id, conversation_id):
        return [SimpleNamespace(user_id=ACTOR), SimpleNamespace(user_id=VIEWER)]


class _Relationships:
    def get_all_blocked_ids(self, user_id):
        return []


class _Presence:
    def __init__(self):
        self.typing = []

    def start_typing(self, user_id, channel_id):
        self.typing.append((user_id, channel_id))

    def stop_typing(self, user_id, channel_id):
        self.typing.append((user_id, channel_id))


class _Connection:
    user_id = ACTOR
    is_authenticated = True
    connection_id = "typing-view-gate"


class _Dispatcher:
    def __init__(self):
        self.events = []

    async def dispatch_event(self, event, user_ids):
        self.events.append((event.event_type.value, list(user_ids)))
        return len(user_ids)


@pytest.fixture(autouse=True)
def _clear_caches():
    hp._typing_audience_cache.clear()
    hp._typing_username_cache.clear()
    yield
    hp._typing_audience_cache.clear()
    hp._typing_username_cache.clear()


def _wire(monkeypatch, servers):
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_messaging", lambda: _Messaging())
    monkeypatch.setattr(api, "get_relationships", lambda: _Relationships())
    monkeypatch.setattr(api, "get_auth", lambda: None)
    dispatcher = _Dispatcher()
    monkeypatch.setattr(ws_mod, "is_setup", lambda: True)
    monkeypatch.setattr(ws_mod, "get_dispatcher", lambda: dispatcher)
    return dispatcher


@pytest.mark.asyncio
@pytest.mark.websocket
async def test_socket_typing_denied_in_channel_without_view(monkeypatch):
    """A socket that lost channels.view must emit no typing to that channel."""
    dispatcher = _wire(monkeypatch, _Servers(viewable=False))
    presence = _Presence()

    await PresenceHandler(presence_module=presence).handle_typing_start(
        _Connection(), {"channel_id": str(CHANNEL)}
    )

    assert dispatcher.events == [], (
        "typing emitted via the DM fallback for a channel the sender cannot view"
    )
    assert presence.typing == [], "typing recorded for a channel the sender cannot view"


@pytest.mark.asyncio
@pytest.mark.websocket
async def test_socket_typing_still_reaches_viewers_of_viewable_channel(monkeypatch):
    """Control: a sender WITH channels.view still fans out to channel viewers."""
    servers = _Servers(viewable=True)
    servers.viewer_id = VIEWER
    dispatcher = _wire(monkeypatch, servers)

    await PresenceHandler(presence_module=_Presence()).handle_typing_start(
        _Connection(), {"channel_id": str(CHANNEL)}
    )

    assert dispatcher.events == [("TYPING_START", [VIEWER])]


@pytest.mark.asyncio
@pytest.mark.websocket
async def test_socket_typing_in_genuine_dm_still_reaches_participants(monkeypatch):
    """Control: a real DM id (no server channel row) keeps the DM fallback."""
    dispatcher = _wire(monkeypatch, _Servers(viewable=False, exists=False))

    await PresenceHandler(presence_module=_Presence()).handle_typing_start(
        _Connection(), {"channel_id": str(CHANNEL)}
    )

    assert dispatcher.events == [("TYPING_START", [VIEWER])]
