"""WEBHOOKS_UPDATE carries a channel id and must reach only that channel's viewers.

The emitter used to dispatch WEBHOOKS_UPDATE with only a ``server_id``, which
the EventRouter widens to every member of the server. A webhook created,
edited or deleted in a restricted channel therefore announced that channel's
activity to members who cannot view it. Scope the audience through the shared
``resolve_channel_event_recipients`` resolver (fail closed), like the other
channel-scoped gateway events.
"""

from types import SimpleNamespace

import pytest

import src.api as api
from src.core.events import gateway_emit
from src.core.events.types import EventType

pytestmark = pytest.mark.unit

CHANNEL = 333
GUILD = 222
ACTOR = 1
VIEWER = 2
NON_VIEWER = 3


@pytest.fixture(autouse=True)
def _threads_unavailable(monkeypatch):
    from src.core import threads

    monkeypatch.setattr(threads, "is_setup", lambda: False)


class _Servers:
    def __init__(self, *, permission_api=True):
        self.permission_api = permission_api

    def get_channel(self, cid, actor_id):
        return SimpleNamespace(server_id=GUILD)

    def get_member_user_ids(self, sid):
        return [ACTOR, VIEWER, NON_VIEWER]

    def has_permission(self, uid, sid, permission, cid):
        if not self.permission_api:
            raise RuntimeError("permission store unavailable")
        if permission != "channels.view":
            return False
        return uid != NON_VIEWER


def _wire(monkeypatch, captured, servers):
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_messaging", lambda: None)
    monkeypatch.setattr(api, "get_relationships", lambda: None)
    monkeypatch.setattr(
        gateway_emit,
        "_emit",
        lambda event_type, data, **kwargs: captured.update(
            event_type=event_type, data=data, kwargs=kwargs
        ),
    )
    gateway_emit.clear_channel_recipient_cache()


@pytest.fixture
def captured(monkeypatch):
    box = {}
    _wire(monkeypatch, box, _Servers())
    yield box
    gateway_emit.clear_channel_recipient_cache()


def test_webhooks_update_is_scoped_to_channel_viewers(captured):
    gateway_emit.emit_webhooks_update(GUILD, channel_id=CHANNEL)

    assert captured["event_type"] is EventType.WEBHOOKS_UPDATE
    assert set(captured["kwargs"]["user_ids"]) == {ACTOR, VIEWER}
    assert NON_VIEWER not in captured["kwargs"]["user_ids"]
    # Authoritative channel scope is carried onto the Event for intent routing.
    assert captured["kwargs"]["server_id"] == GUILD
    assert captured["kwargs"]["channel_id"] == CHANNEL
    assert captured["data"]["channel_id"] == str(CHANNEL)


def test_webhooks_update_fails_closed_without_channel(captured):
    gateway_emit.emit_webhooks_update(GUILD, channel_id=None)
    assert captured["kwargs"]["user_ids"] == []


def test_webhooks_update_fails_closed_when_view_lookup_fails(monkeypatch, captured):
    _wire(monkeypatch, captured, _Servers(permission_api=False))
    gateway_emit.emit_webhooks_update(GUILD, channel_id=CHANNEL)
    assert captured["kwargs"]["user_ids"] == []
