"""HTTP-level reaction contract, driven with real users.

The reaction manager suite pins the core semantics (duplicate rows, quotas,
block filters, cache coherence) and several route-level unit tests pin single
guards in isolation. What was not pinned is the composed HTTP surface a client
actually talks to, exercised end to end with two reacting users:

* adding is idempotent per ``(user, emoji)`` and never writes a second row;
* removing is idempotent once no reaction of that emoji remains, while a
  removal targeting somebody else's reaction is denied;
* the aggregate list reports the right count and a per-viewer ``me`` flag, and
  the reactor roster is scoped to the message's channel;
* a deleted message answers every reaction surface with the same
  existence-blind 404 as an id that never existed;
* reads follow channel view (a member who cannot see the channel gets the
  same 404 as a missing message), while writes additionally require the
  reaction permission;
* custom-emoji markup and unicode emoji are both accepted, and malformed,
  invisible-character or unknown tokens get the documented 4xx codes;
* the gateway fan-out carries the exact REACTION_ADD / REACTION_REMOVE payload
  and only reaches members who can view the channel, never the actor.

Run with: pytest -n 0 -q src/tests/api/test_reaction_http_contract.py
"""

from __future__ import annotations

import asyncio
import uuid
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import quote

import pytest

from src.core.events.types import EventType
from src.utils import encryption

API = "/api/v1"
THUMB = "👍"
HEART = "❤"

#: Smallest valid PNG, accepted by the custom-emoji upload validator.
PNG_1X1 = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
    b"\x00\x00\x05\x00\x01\x0d\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)

MISSING_MESSAGE_ID = 987654321012345678

pytestmark = [pytest.mark.api, pytest.mark.integration]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _register(auth_manager, prefix: str):
    unique = uuid.uuid4().hex[:8]
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=f"{prefix}_{unique}",
            email=f"{prefix}_{unique}@test.local",
            password="TestPass123!",
        )
    with patch.object(encryption, "verify_password", return_value=True):
        result = auth_manager.login(f"{prefix}_{unique}", "TestPass123!")
    return user, _headers(result.token)


@pytest.fixture
def env(modules, test_client, test_user_with_token, monkeypatch):
    """A server channel plus owner, member, outsider, no-view and no-react users.

    ``no_view`` is a server member with a channel override denying
    ``channels.view`` / ``messages.read``; ``no_react`` keeps view access but
    loses ``messages.add_reactions``.
    """
    owner = test_user_with_token["user"]
    server = modules.servers.create_server(
        owner.id, f"Reaction HTTP {uuid.uuid4().hex[:6]}"
    )
    channel = modules.servers.create_channel(
        owner.id, server.id, "general", channel_type=modules.servers.ChannelType.TEXT
    )

    member, member_headers = _register(modules.auth, "rxnmember")
    modules.servers.add_member(server.id, member.id)
    outsider, outsider_headers = _register(modules.auth, "rxnoutsider")
    no_view, no_view_headers = _register(modules.auth, "rxnnview")
    modules.servers.add_member(server.id, no_view.id)
    modules.servers.set_channel_override(
        owner.id,
        channel.id,
        "member",
        no_view.id,
        deny={"channels.view": True, "messages.read": True},
    )
    no_react, no_react_headers = _register(modules.auth, "rxnnoreact")
    modules.servers.add_member(server.id, no_react.id)
    modules.servers.set_channel_override(
        owner.id,
        channel.id,
        "member",
        no_react.id,
        deny={"messages.add_reactions": True},
    )

    # The shared reaction fixture is built without its servers/messaging peers;
    # wire them so the routes exercise their real permission gates.
    modules.reactions._servers = modules.servers
    modules.reactions._messaging = modules.messaging

    message = modules.messaging.send_message(
        owner.id, channel.conversation_id, "react to me"
    )

    # Capture detached fan-out coroutines so a test can drain and inspect them.
    captured = []

    class _Dispatcher:
        def __init__(self):
            self.events = []

        async def dispatch_event(self, event, user_ids, **kwargs):
            self.events.append((event, [int(uid) for uid in user_ids]))
            return 1

    dispatcher = _Dispatcher()
    import src.api.websocket as ws_module

    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: dispatcher)
    monkeypatch.setattr(
        "src.api.routes.reactions._reaction_tasks.spawn",
        lambda coro: captured.append(coro),
    )

    def drain():
        for coro in captured:
            asyncio.run(coro)
        captured.clear()
        events = list(dispatcher.events)
        dispatcher.events.clear()
        return events

    yield SimpleNamespace(
        client=test_client,
        modules=modules,
        db=modules._db,
        owner=owner,
        member=member,
        outsider=outsider,
        no_view=no_view,
        no_react=no_react,
        server=server,
        channel=channel,
        message=message,
        owner_headers=_headers(test_user_with_token["token"]),
        member_headers=member_headers,
        outsider_headers=outsider_headers,
        no_view_headers=no_view_headers,
        no_react_headers=no_react_headers,
        drain=drain,
    )

    # Never leave unawaited fan-out coroutines behind for a test that did not
    # drain them.
    for coro in captured:
        coro.close()


def _collection(env, message_id=None, channel_id=None) -> str:
    return (
        f"{API}/channels/{channel_id or env.channel.id}"
        f"/messages/{message_id or env.message.id}/reactions"
    )


def _reaction(env, emoji=THUMB, message_id=None, channel_id=None) -> str:
    return f"{_collection(env, message_id, channel_id)}/{quote(emoji, safe='')}"


def _success(response):
    assert response.status_code == 200, response.text
    assert response.json() == {"success": True, "message": None}


def _pills(response):
    assert response.status_code == 200, response.text
    return [(p["emoji"], p["count"], p["me"]) for p in response.json()]


def _not_found(response):
    assert response.status_code == 404, response.text
    return response.json()


def _rows(env):
    return env.db.fetch_all(
        "SELECT user_id, emoji FROM react_reactions WHERE message_id = ?",
        (env.message.id,),
    )


def test_add_is_idempotent_per_user_and_emoji(env):
    """Re-adding the same reaction is a 200 no-op, not a duplicate row."""
    for _ in range(2):
        _success(env.client.put(_reaction(env), headers=env.member_headers))
    for _ in range(2):
        _success(env.client.put(_reaction(env), headers=env.owner_headers))

    rows = _rows(env)
    assert len(rows) == 2
    assert {(row["user_id"], row["emoji"]) for row in rows} == {
        (env.member.id, THUMB),
        (env.owner.id, THUMB),
    }


def test_aggregate_counts_and_me_flags_are_per_viewer(env):
    """The same pill is count=2 for both reactors, but ``me`` is viewer-bound."""
    _success(env.client.put(_reaction(env, THUMB), headers=env.member_headers))
    _success(env.client.put(_reaction(env, THUMB), headers=env.owner_headers))
    _success(env.client.put(_reaction(env, HEART), headers=env.owner_headers))

    assert _pills(env.client.get(_collection(env), headers=env.member_headers)) == [
        (THUMB, 2, True),
        (HEART, 1, False),
    ]
    assert _pills(env.client.get(_collection(env), headers=env.owner_headers)) == [
        (THUMB, 2, True),
        (HEART, 1, True),
    ]

    roster = env.client.get(_reaction(env, THUMB), headers=env.owner_headers)
    assert roster.status_code == 200, roster.text
    assert {entry["user_id"] for entry in roster.json()} == {
        str(env.member.id),
        str(env.owner.id),
    }

    # A viewer who cannot see the channel gets the existence-blind 404 from
    # both the aggregate and the roster, exactly like a missing message.
    for url in (_collection(env), _reaction(env, THUMB)):
        hidden = env.client.get(url, headers=env.no_view_headers)
        absent = env.client.get(
            url.replace(str(env.message.id), str(MISSING_MESSAGE_ID)),
            headers=env.no_view_headers,
        )
        assert hidden.status_code == 404, hidden.text
        assert hidden.json() == absent.json()
    outsider = env.client.get(_collection(env), headers=env.outsider_headers)
    assert outsider.status_code == 404, outsider.text


def test_remove_is_idempotent_and_other_users_reaction_is_denied(env):
    """Own removal repeats as 200; a reaction owned by someone else is 403."""
    _success(env.client.put(_reaction(env), headers=env.member_headers))
    _success(env.client.delete(_reaction(env), headers=env.member_headers))
    _success(env.client.delete(_reaction(env), headers=env.member_headers))
    assert _rows(env) == []

    # Only the owner reacted: the member has nothing to remove and must not be
    # allowed to remove the owner's row.
    _success(env.client.put(_reaction(env), headers=env.owner_headers))
    denied = env.client.delete(_reaction(env), headers=env.member_headers)
    assert denied.status_code == 403, denied.text
    assert denied.json() == {"error": {"code": 403, "message": "Access denied"}}
    assert len(_rows(env)) == 1

    # With both users reacted, each removal deletes only the caller's row; the
    # second attempt is then denied because the other user's row remains.
    _success(env.client.put(_reaction(env), headers=env.member_headers))
    _success(env.client.delete(_reaction(env), headers=env.member_headers))
    assert [(row["user_id"], row["emoji"]) for row in _rows(env)] == [
        (env.owner.id, THUMB)
    ]
    assert (
        env.client.delete(_reaction(env), headers=env.member_headers).status_code == 403
    )

    _success(env.client.delete(_reaction(env), headers=env.owner_headers))
    _success(env.client.delete(_reaction(env), headers=env.owner_headers))
    assert _rows(env) == []


def test_reactions_on_deleted_message_are_existence_blind_404(env):
    """After a delete every reaction surface answers like a never-existing id."""
    _success(env.client.put(_reaction(env), headers=env.owner_headers))
    assert env.modules.messaging.delete_message(env.owner.id, env.message.id)

    cases = [
        ("GET", _collection(env)),
        ("GET", _reaction(env)),
        ("PUT", _reaction(env)),
        ("DELETE", _reaction(env)),
    ]
    for method, url in cases:
        deleted = env.client.request(method, url, headers=env.owner_headers)
        absent = env.client.request(
            method,
            url.replace(str(env.message.id), str(MISSING_MESSAGE_ID)),
            headers=env.owner_headers,
        )
        assert deleted.status_code == 404, (method, url, deleted.text)
        assert (
            deleted.json()
            == absent.json()
            == {"error": {"code": 404, "message": "Message not found"}}
        )


def test_reaction_access_follows_channel_view_and_reaction_permission(env):
    """Reads require channel view; writes also require messages.add_reactions."""
    _success(env.client.put(_reaction(env), headers=env.owner_headers))

    # A member who cannot see the channel gets the same 404 as a missing
    # message on reads; writes are the documented authenticated-but-forbidden
    # 403 (pinned at the route level by test_reaction_add_requires_channel_view).
    hidden = env.client.get(_collection(env), headers=env.no_view_headers)
    absent = env.client.get(
        _collection(env, message_id=MISSING_MESSAGE_ID), headers=env.no_view_headers
    )
    assert hidden.status_code == 404, hidden.text
    assert hidden.json() == absent.json()

    assert (
        env.client.put(_reaction(env), headers=env.no_view_headers).status_code == 403
    )
    assert (
        env.client.delete(_reaction(env), headers=env.no_view_headers).status_code
        == 403
    )

    # View but no messages.add_reactions: the write is denied, the read works.
    no_react_put = env.client.put(_reaction(env), headers=env.no_react_headers)
    assert no_react_put.status_code == 403, no_react_put.text
    assert no_react_put.json() == {"error": {"code": 403, "message": "Access denied"}}
    assert _pills(env.client.get(_collection(env), headers=env.no_react_headers)) == [
        (THUMB, 1, False)
    ]


def test_custom_and_unicode_emoji_validation(env):
    """Unicode and custom markup round-trip; malformed tokens get exact 4xx."""
    modules = env.modules
    _success(env.client.put(_reaction(env, THUMB), headers=env.owner_headers))
    assert _pills(env.client.get(_collection(env), headers=env.owner_headers)) == [
        (THUMB, 1, True)
    ]

    custom = modules.reactions.create_custom_emoji(
        env.owner.id, env.server.id, "party", PNG_1X1, "image/png"
    )
    _success(
        env.client.put(
            _reaction(env, f"<:party:{custom.id}>"), headers=env.owner_headers
        )
    )
    pills = env.client.get(_collection(env), headers=env.owner_headers).json()
    custom_pill = next(p for p in pills if p["emoji"] == f"<:party:{custom.id}>")
    assert custom_pill["is_custom"] is True
    assert custom_pill["custom_emoji_id"] == str(custom.id)
    assert custom_pill["count"] == 1
    assert custom_pill["me"] is True

    # A legitimate custom token is longer than a unicode emoji: a 16-char name
    # plus a snowflake id. The HTTP boundary must not reject it.
    long_named = modules.reactions.create_custom_emoji(
        env.owner.id, env.server.id, "long_emoji_name", PNG_1X1, "image/png"
    )
    _success(
        env.client.put(
            _reaction(env, f"<:long_emoji_name:{long_named.id}>"),
            headers=env.owner_headers,
        )
    )

    # Malformed characters and invisible controls are rejected at the route
    # boundary with the documented 400 (never a 500).
    for bad in ("abc", "\u200b", " "):
        response = env.client.put(_reaction(env, bad), headers=env.owner_headers)
        assert response.status_code == 400, (bad, response.text)
        assert response.json()["error"]["code"] == 400

    malformed = env.client.put(_reaction(env, "<:invalid>"), headers=env.owner_headers)
    assert malformed.status_code == 400, malformed.text

    # A well-formed custom token for an emoji that does not exist (or belongs
    # to a server the reactor is not in) is refused without revealing which.
    ghost = env.client.put(
        _reaction(env, "<:ghost:999999999999999999>"), headers=env.owner_headers
    )
    _not_found(ghost)

    other_server = modules.servers.create_server(
        env.owner.id, f"Other {uuid.uuid4().hex[:6]}"
    )
    foreign = modules.reactions.create_custom_emoji(
        env.owner.id, other_server.id, "foreign", PNG_1X1, "image/png"
    )
    foreign_response = env.client.put(
        _reaction(env, f"<:foreign:{foreign.id}>"), headers=env.member_headers
    )
    _not_found(foreign_response)


def test_gateway_reaction_add_and_remove_payloads_and_audience(env):
    """ADD/REMOVE carry the exact payload and skip the actor and hidden members."""
    _success(env.client.put(_reaction(env), headers=env.member_headers))

    events = env.drain()
    assert len(events) == 1
    added, add_audience = events[0]
    assert added.event_type is EventType.MESSAGE_REACTION_ADD
    assert added.data == {
        "user_id": str(env.member.id),
        "message_id": str(env.message.id),
        "channel_id": str(env.channel.id),
        "emoji": THUMB,
    }
    assert set(add_audience) == {env.owner.id, env.no_react.id}
    assert env.member.id not in add_audience  # actor never gets an echo
    assert env.no_view.id not in add_audience  # channels.view denied
    assert env.outsider.id not in add_audience  # not a member

    _success(env.client.delete(_reaction(env), headers=env.member_headers))
    events = env.drain()
    assert len(events) == 1
    removed, remove_audience = events[0]
    assert removed.event_type is EventType.MESSAGE_REACTION_REMOVE
    assert removed.data == {
        "user_id": str(env.member.id),
        "message_id": str(env.message.id),
        "channel_id": str(env.channel.id),
        "emoji": THUMB,
    }
    assert set(remove_audience) == {env.owner.id, env.no_react.id}
    assert env.no_view.id not in remove_audience
