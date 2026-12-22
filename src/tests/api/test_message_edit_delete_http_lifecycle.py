"""HTTP-level message edit/delete lifecycle contract, driven with real users.

The messaging suite already pins the edit/delete service semantics
(``src/tests/messaging/test_message_edit_delete_contract.py``) and the
broadcast helpers in isolation (``src/tests/api/test_dual_tombstone_contract.py``).
What was not pinned is the HTTP surface that composes them: which status code a
given caller gets, what the tombstone response looks like after a refetch,
which read/write surfaces the deletion revokes, and which gateway payloads the
route emits.

Every test here goes through the FastAPI test client with real logged-in
users: the server owner, the message author, a plain member, a member holding
``messages.manage`` and a stranger outside the server. The shared-worktree
module graph is the production one wired by ``test_client``.

Run with: pytest -n 0 -q src/tests/api/test_message_edit_delete_http_lifecycle.py
"""

from __future__ import annotations

import asyncio
import uuid
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.utils import encryption

API = "/api/v1"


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
def message_env(modules, test_client, automod_manager, test_user_with_token):
    """A server + channel, five real callers and the wired HTTP app."""
    from src.core import messaging as messaging_module

    owner = test_user_with_token["user"]
    server = modules.servers.create_server(
        owner.id, f"Message HTTP {uuid.uuid4().hex[:6]}"
    )
    channel = modules.servers.create_channel(
        owner.id, server.id, "general", channel_type=modules.servers.ChannelType.TEXT
    )
    other_channel = modules.servers.create_channel(
        owner.id, server.id, "other", channel_type=modules.servers.ChannelType.TEXT
    )

    author, author_headers = _register(modules.auth, "msgauthor")
    plain, plain_headers = _register(modules.auth, "msgplain")
    moderator, moderator_headers = _register(modules.auth, "msgmod")
    stranger, stranger_headers = _register(modules.auth, "msgstranger")

    for member in (author, plain, moderator):
        modules.servers.add_member(server.id, member.id)
    base_role = modules.servers.create_role(
        owner.id,
        server.id,
        f"Message Base {uuid.uuid4().hex[:6]}",
        permissions={"channels.view": True, "messages.send": True},
    )
    for member in (author, plain):
        modules.servers.assign_role(owner.id, server.id, member.id, base_role.id)
    mod_role = modules.servers.create_role(
        owner.id,
        server.id,
        f"Message Mod {uuid.uuid4().hex[:6]}",
        permissions={
            "channels.view": True,
            "messages.send": True,
            "messages.manage": True,
        },
    )
    modules.servers.assign_role(owner.id, server.id, moderator.id, mod_role.id)

    # The reaction fixture is built without its servers/messaging peers; wire
    # them so the reaction routes exercise their real permission gates.
    modules.reactions._servers = modules.servers
    modules.reactions._messaging = modules.messaging

    # The ack route reaches the module-level messaging helper, which production
    # bootstrap initialises; mirror that and restore the previous global.
    previous = (messaging_module._manager, messaging_module._setup_complete)
    messaging_module.setup(modules._db, modules.auth)

    yield SimpleNamespace(
        client=test_client,
        modules=modules,
        db=modules._db,
        owner=owner,
        author=author,
        plain=plain,
        moderator=moderator,
        stranger=stranger,
        server=server,
        channel=channel,
        other_channel=other_channel,
        owner_headers=_headers(test_user_with_token["token"]),
        author_headers=author_headers,
        plain_headers=plain_headers,
        moderator_headers=moderator_headers,
        stranger_headers=stranger_headers,
    )

    messaging_module._manager, messaging_module._setup_complete = previous


def _send(env, content="hello", headers=None, **extra):
    response = env.client.post(
        f"{API}/channels/{env.channel.id}/messages",
        headers=headers or env.author_headers,
        json={"content": content, **extra},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _edit(env, message_id, content, headers=None, **extra):
    return env.client.patch(
        f"{API}/channels/{env.channel.id}/messages/{message_id}",
        headers=headers or env.author_headers,
        json={"content": content, **extra},
    )


def _delete(env, message_id, headers=None, channel_id=None):
    return env.client.delete(
        f"{API}/channels/{channel_id or env.channel.id}/messages/{message_id}",
        headers=headers or env.author_headers,
    )


def _assert_not_found(response):
    assert response.status_code == 404, response.text
    assert response.json() == {"error": {"code": 404, "message": "Message not found"}}


# --- edits -----------------------------------------------------------------


def test_author_edit_preserves_identity_flags_and_embeds(message_env):
    """PATCH edits content only: identity, pin flag and embeds survive."""
    env = message_env
    embed = {"type": "link", "url": "https://example.com/x", "title": "kept"}
    sent = _send(env, content="original", embeds=[embed])
    message_id = sent["id"]
    assert (
        env.client.put(
            f"{API}/channels/{env.channel.id}/pins/{message_id}",
            headers=env.author_headers,
        ).status_code
        == 200
    )

    edited = _edit(env, message_id, "first edit")
    assert edited.status_code == 200, edited.text
    body = edited.json()
    assert body["id"] == message_id
    assert body["author_id"] == sent["author_id"]
    assert body["created_at"] == sent["created_at"]
    assert body["content"] == "first edit"
    assert body["edited_at"] is not None
    assert body["edited_at"] >= body["created_at"]
    assert body["pinned"] is True
    assert body["deleted"] is False
    assert body["embeds"] == [embed]

    # The edit surface accepts content (+ the CAS token) only: embeds/flags in
    # the body are ignored, never a second write path for them.
    ignored = _edit(env, message_id, "second edit", embeds=[], flags=1)
    assert ignored.status_code == 200, ignored.text
    assert ignored.json()["embeds"] == [embed]
    assert ignored.json()["edited_at"] >= body["edited_at"]


def test_edit_optimistic_concurrency_token(message_env):
    """A stale expected_edited_at is a 409; the current revision succeeds."""
    env = message_env
    sent = _send(env, content="cas")
    first = _edit(env, sent["id"], "one")
    assert first.status_code == 200, first.text

    stale = _edit(env, sent["id"], "two", expected_edited_at=sent["created_at"])
    assert stale.status_code == 409, stale.text
    error = stale.json()["error"]
    assert error["code"] == "EDIT_CONFLICT"
    assert error["expected_edited_at"] == sent["created_at"]
    assert error["actual_edited_at"] == first.json()["edited_at"]

    current = _edit(
        env, sent["id"], "two", expected_edited_at=first.json()["edited_at"]
    )
    assert current.status_code == 200, current.text
    assert current.json()["content"] == "two"


def test_non_author_edit_is_403_and_stranger_is_404(message_env):
    """Edit is author-only; outsiders get the same 404 as a missing id."""
    env = message_env
    sent = _send(env, content="mine")

    for headers in (env.plain_headers, env.moderator_headers, env.owner_headers):
        denied = _edit(env, sent["id"], "hijack", headers=headers)
        assert denied.status_code == 403, denied.text
        assert denied.json() == {"error": {"code": 403, "message": "Access denied"}}

    # Existence-blind: a stranger cannot tell the real id from an absent one,
    # and the denial is byte-identical for a member probing an absent id.
    real = _edit(env, sent["id"], "x", headers=env.stranger_headers)
    absent = _edit(env, 999999999999999999, "x", headers=env.stranger_headers)
    _assert_not_found(real)
    assert real.json() == absent.json()

    member_absent = _edit(env, 999999999999999999, "x", headers=env.plain_headers)
    _assert_not_found(member_absent)

    # The URL channel must own the message: a viewable sibling channel is not
    # a second address for the same message.
    wrong_channel = env.client.patch(
        f"{API}/channels/{env.other_channel.id}/messages/{sent['id']}",
        headers=env.author_headers,
        json={"content": "elsewhere"},
    )
    _assert_not_found(wrong_channel)


def test_edit_window_override_for_permission_holder(message_env, monkeypatch):
    """Past the window: plain author 403, messages.manage author 200."""
    env = message_env
    monkeypatch.setitem(
        env.modules.messaging._message_svc._config, "edit_window_seconds", 60
    )

    def _age(message_id):
        row = env.db.fetch_one(
            "SELECT created_at FROM msg_messages WHERE id = ?", (int(message_id),)
        )
        env.db.execute(
            "UPDATE msg_messages SET created_at = ? WHERE id = ?",
            (int(row["created_at"]) - 61_000, int(message_id)),
        )

    plain_message = _send(env, content="aged plain")
    _age(plain_message["id"])
    expired = _edit(env, plain_message["id"], "late")
    assert expired.status_code == 403, expired.text
    assert expired.json()["error"]["code"] == "EDIT_WINDOW_EXPIRED"

    mod_message = _send(env, content="aged mod", headers=env.moderator_headers)
    _age(mod_message["id"])
    allowed = _edit(
        env, mod_message["id"], "late but permitted", headers=env.moderator_headers
    )
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["content"] == "late but permitted"


# --- deletes ---------------------------------------------------------------


def test_delete_permission_matrix(message_env):
    """Author, moderator and owner may delete; a plain member may not."""
    env = message_env

    first = _send(env, content="author deletes")
    denied = _delete(env, first["id"], headers=env.plain_headers)
    assert denied.status_code == 403, denied.text
    assert denied.json() == {"error": {"code": 403, "message": "Access denied"}}
    assert _delete(env, first["id"]).status_code == 200

    second = _send(env, content="moderator deletes")
    assert _delete(env, second["id"], headers=env.moderator_headers).status_code == 200

    third = _send(env, content="owner deletes")
    assert _delete(env, third["id"], headers=env.owner_headers).status_code == 200

    # Existence-blind for a non-member, and a repeated delete stays a success
    # (the tombstone is idempotent, not a 404).
    fourth = _send(env, content="stranger probes")
    stranger = _delete(env, fourth["id"], headers=env.stranger_headers)
    absent = _delete(env, 999999999999999999, headers=env.stranger_headers)
    _assert_not_found(stranger)
    assert stranger.json() == absent.json()
    assert _delete(env, fourth["id"]).status_code == 200
    assert _delete(env, fourth["id"]).status_code == 200

    _assert_not_found(_delete(env, 999999999999999999))

    wrong_channel = _delete(env, fourth["id"], channel_id=env.other_channel.id)
    _assert_not_found(wrong_channel)


def test_delete_tombstone_is_listed_with_content_cleared(message_env):
    """A soft delete keeps the row: refetches render a blank tombstone."""
    env = message_env
    sent = _send(env, content="delete me")
    message_id = sent["id"]

    assert _delete(env, message_id).status_code == 200

    fetched = env.client.get(
        f"{API}/channels/{env.channel.id}/messages/{message_id}",
        headers=env.plain_headers,
    )
    assert fetched.status_code == 200, fetched.text
    tombstone = fetched.json()
    assert tombstone["id"] == message_id
    assert tombstone["author_id"] == sent["author_id"]
    assert tombstone["deleted"] is True
    assert tombstone["content"] == ""
    assert tombstone["metadata"]["deleted_by_user"] is True

    listing = env.client.get(
        f"{API}/channels/{env.channel.id}/messages", headers=env.plain_headers
    )
    assert listing.status_code == 200, listing.text
    listed = {message["id"]: message for message in listing.json()}
    assert message_id in listed
    assert listed[message_id]["deleted"] is True
    assert listed[message_id]["content"] == ""

    # A tombstone cannot be edited back to life.
    _assert_not_found(_edit(env, message_id, "resurrect"))


def test_reactions_are_denied_after_delete(message_env):
    """Reaction reads and writes on a deleted message are 404."""
    env = message_env
    sent = _send(env, content="react")
    message_id = sent["id"]
    reaction_url = f"{API}/channels/{env.channel.id}/messages/{message_id}/reactions"
    added = env.client.put(f"{reaction_url}/%F0%9F%91%8D", headers=env.owner_headers)
    assert added.status_code == 200, added.text
    before = env.client.get(reaction_url, headers=env.plain_headers)
    assert before.status_code == 200, before.text
    assert before.json()[0]["count"] == 1

    assert _delete(env, message_id).status_code == 200

    after = env.client.get(reaction_url, headers=env.plain_headers)
    _assert_not_found(after)
    denied_write = env.client.put(
        f"{reaction_url}/%F0%9F%91%8D", headers=env.owner_headers
    )
    _assert_not_found(denied_write)


def test_delete_revokes_attachment_access_for_peers(message_env, monkeypatch):
    """A non-uploader loses the attachment once its message is deleted."""
    env = message_env
    from src.utils import security as security_mod

    # This pins delete semantics, not SSRF: the URL validator is a separate,
    # densely tested surface and cannot resolve a test host.
    monkeypatch.setattr(
        security_mod.URLValidator,
        "validate_url_for_request",
        lambda self, url: ("cdn.example.com", "93.184.216.34"),
    )

    uploaded = env.client.post(
        f"{API}/channels/{env.channel.id}/attachments",
        headers=env.author_headers,
        files={"file": ("lifecycle.txt", b"attachment body", "text/plain")},
    )
    assert uploaded.status_code == 200, uploaded.text
    upload = uploaded.json()
    sent = _send(
        env,
        content="with attachment",
        attachments=[
            {
                "filename": upload["filename"],
                "content_type": upload["content_type"],
                "size": upload["size"],
                "url": f"http://testserver{upload['url']}",
                "hash": upload["hash"],
            }
        ],
    )
    assert sent["attachments"], sent
    attachment_url = upload["url"]

    # A peer participant can read it while the message is live.
    assert env.client.get(attachment_url, headers=env.owner_headers).status_code == 200

    assert _delete(env, sent["id"]).status_code == 200

    # The link is revoked for every other participant...
    revoked = env.client.get(attachment_url, headers=env.owner_headers)
    assert revoked.status_code == 403, revoked.text
    assert revoked.json() == {
        "error": {"code": 403, "message": "Access denied to this file"}
    }
    # ...while the uploader keeps access to their own file: a message delete
    # does not delete the stored media.
    assert env.client.get(attachment_url, headers=env.author_headers).status_code == 200


def test_pin_and_ack_state_after_delete(message_env):
    """A deleted message leaves the pins page and acks as a no-op."""
    env = message_env
    sent = _send(env, content="pin and ack")
    message_id = sent["id"]
    pins_url = f"{API}/channels/{env.channel.id}/pins"

    assert (
        env.client.put(
            f"{pins_url}/{message_id}", headers=env.author_headers
        ).status_code
        == 200
    )
    warm = env.client.get(pins_url, headers=env.author_headers)
    assert warm.status_code == 200, warm.text
    assert message_id in [message["id"] for message in warm.json()]

    ack_url = f"{API}/channels/{env.channel.id}/messages/ack"
    acked = env.client.post(
        ack_url, headers=env.owner_headers, params={"message_id": message_id}
    )
    assert acked.status_code == 200, acked.text
    assert acked.json()["messages_marked"] == 1

    assert _delete(env, message_id).status_code == 200

    # The warm pins page must not keep serving the deleted message.
    cold = env.client.get(pins_url, headers=env.author_headers)
    assert cold.status_code == 200, cold.text
    assert [message["id"] for message in cold.json()] == []

    re_pin = env.client.put(f"{pins_url}/{message_id}", headers=env.author_headers)
    _assert_not_found(re_pin)

    re_ack = env.client.post(
        ack_url, headers=env.owner_headers, params={"message_id": message_id}
    )
    assert re_ack.status_code == 200, re_ack.text
    assert re_ack.json()["messages_marked"] == 0
    unread = env.client.get(
        f"{API}/channels/{env.channel.id}/messages/unread", headers=env.owner_headers
    )
    assert unread.status_code == 200, unread.text
    assert unread.json()["unread_count"] == 0


# --- gateway payloads ------------------------------------------------------


def _capture_broadcasts(monkeypatch):
    """Capture the detached fan-out coroutines instead of scheduling them."""
    import src.api.websocket as ws_module
    from src.api.routes.messages.messages_crud import broadcast as broadcast_module

    captured = []

    class _Dispatcher:
        def __init__(self):
            self.dispatched = []

        async def dispatch_event(self, event, user_ids):
            self.dispatched.append((event, [str(user_id) for user_id in user_ids]))

    dispatcher = _Dispatcher()
    monkeypatch.setattr(
        broadcast_module,
        "_spawn_broadcast",
        lambda coro: captured.append(coro) or True,
    )
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: dispatcher)

    def _drain():
        for coro in captured:
            asyncio.run(coro)
        captured.clear()
        events = list(dispatcher.dispatched)
        dispatcher.dispatched.clear()
        return events

    return _drain


def test_gateway_edit_and_delete_payloads(message_env, monkeypatch):
    """Edit emits one MESSAGE_UPDATE; delete emits a tombstone + MESSAGE_DELETE."""
    env = message_env
    from src.core.events.types import EventType

    drain = _capture_broadcasts(monkeypatch)
    sent = _send(env, content="gateway before")
    drain()  # drop the MESSAGE_CREATE fan-out
    message_id = sent["id"]

    assert _edit(env, message_id, "gateway after").status_code == 200
    edit_events = drain()
    assert len(edit_events) == 1
    update, recipients = edit_events[0]
    assert update.event_type is EventType.MESSAGE_UPDATE
    assert update.data["id"] == message_id
    assert update.data["content"] == "gateway after"
    assert update.data["edited_at"] is not None
    assert update.data["channel_id"] == str(env.channel.id)
    expected_audience = {
        str(env.owner.id),
        str(env.author.id),
        str(env.plain.id),
        str(env.moderator.id),
    }
    assert set(recipients) == expected_audience

    assert _delete(env, message_id).status_code == 200
    delete_events = drain()
    assert [event.event_type for event, _ in delete_events] == [
        EventType.MESSAGE_UPDATE,
        EventType.MESSAGE_DELETE,
    ]
    tombstone, tombstone_recipients = delete_events[0]
    assert tombstone.data["id"] == message_id
    assert tombstone.data["deleted"] is True
    assert tombstone.data["content"] == ""
    assert tombstone.data["channel_id"] == str(env.channel.id)
    removal, removal_recipients = delete_events[1]
    assert removal.data["id"] == message_id
    assert removal.data["channel_id"] == str(env.channel.id)
    assert removal.data["server_id"] == str(env.server.id)
    assert removal.data["guild_id"] == str(env.server.id)
    assert removal.data["user_id"] == str(env.author.id)
    assert set(tombstone_recipients) == expected_audience
    assert set(removal_recipients) == expected_audience
