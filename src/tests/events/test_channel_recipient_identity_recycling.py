"""A recycled source identity must not replay another channel audience.

``resolve_channel_event_recipients`` memoizes the fully resolved audience of a
channel-scoped gateway event (typing / read receipts / reactions / pins) in a
bounded, short-TTL cache. The memo key folded in ``id(servers)``,
``id(messaging)``, ``id(relationships)`` and ``id(threads_module)`` as
"audience-source identity" guards. Integer addresses do not pin their objects:
once a wired source is replaced (e.g. a re-setup wires fresh modules), CPython
may hand its address to the new source. With every other key component
identical (same channel/guild/actor/RBAC epoch), the recycled address hits the
stale entry and replays another source's recipient list -- a stale
``channels.view`` authorization verdict with no per-recipient re-check at this
layer, leaking private channel events to the wrong users.

The regression forces the address collision deterministically by patching
``id`` so a fresh source reports the recycled address of the warmed one. Before
the fix the stale audience is served; after the fix the key carries a stable,
non-recycled identity and the audience is resolved afresh.
"""

import builtins
from types import SimpleNamespace

import pytest

import src.api as api

from src.core.events.gateway_emit import (
    clear_channel_recipient_cache,
    resolve_channel_event_recipients,
)

CHANNEL = 777
GUILD = 666
ACTOR = 1


class _Servers:
    def __init__(self, viewers):
        self.viewers = set(viewers)

    def get_channel(self, cid, actor_id):
        return SimpleNamespace(server_id=GUILD)

    def get_member_user_ids(self, sid):
        return [1, 2, 3, 4, 5]

    def has_permission(self, uid, sid, permission, cid):
        return uid in self.viewers


@pytest.fixture(autouse=True)
def _threads_unavailable(monkeypatch):
    """Force the private-thread fast path off so the server path is hit."""
    from src.core import threads

    monkeypatch.setattr(threads, "is_setup", lambda: False)
    monkeypatch.setattr(api, "get_messaging", lambda: None)
    monkeypatch.setattr(api, "get_relationships", lambda: None)
    clear_channel_recipient_cache()
    yield
    clear_channel_recipient_cache()


def test_recycled_server_source_identity_cannot_replay_another_audience(monkeypatch):
    real_id = builtins.id

    first = _Servers(viewers={2, 3})
    monkeypatch.setattr(api, "get_servers", lambda: first)
    assert resolve_channel_event_recipients(
        CHANNEL, guild_id=GUILD, actor_id=ACTOR
    ) == [2, 3]

    second = _Servers(viewers={4, 5})
    monkeypatch.setattr(api, "get_servers", lambda: second)
    recycled = real_id(first)

    def recycled_id(obj):
        if real_id(obj) == real_id(second):
            return recycled
        return real_id(obj)

    monkeypatch.setattr(builtins, "id", recycled_id)

    assert resolve_channel_event_recipients(
        CHANNEL, guild_id=GUILD, actor_id=ACTOR
    ) == [4, 5]
