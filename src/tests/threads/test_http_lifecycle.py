"""HTTP-level thread lifecycle contract, driven with two real users.

The thread suite already pins each manager operation in isolation. What was
not pinned is the HTTP surface that composes them: which route drives which
lifecycle transition, what the response reports afterwards, and which gateway
event each transition emits. Every test here goes through the FastAPI test
client with two logged-in users (the server owner and a regular member), and
the shared-worktree module graph is the production one wired by
``test_client``.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.utils import encryption


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _thread_ids(payload) -> list:
    return [thread["id"] for thread in payload]


@pytest.fixture
def thread_env(modules, test_client, automod_manager, test_user_with_token):
    """A server + channel, an owner token and a regular-member token."""
    owner = test_user_with_token["user"]
    server = modules.servers.create_server(
        owner.id, f"Thread HTTP {uuid.uuid4().hex[:6]}"
    )
    channel = modules.servers.create_channel(
        owner.id, server.id, "general", channel_type=modules.servers.ChannelType.TEXT
    )
    other_channel = modules.servers.create_channel(
        owner.id, server.id, "other", channel_type=modules.servers.ChannelType.TEXT
    )

    username = f"threadpeer_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        peer = modules.auth.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    with patch.object(encryption, "verify_password", return_value=True):
        peer_login = modules.auth.login(username, "TestPass123!")

    # The peer starts OUTSIDE the server so permission denials are real (the
    # default @everyone role already grants ``threads.create_public``).
    # ``_join_peer`` adds them with baseline member grants when a test needs
    # them inside.
    return SimpleNamespace(
        client=test_client,
        modules=modules,
        db=modules._db,
        owner=owner,
        peer=peer,
        server=server,
        channel=channel,
        other_channel=other_channel,
        owner_headers=_headers(test_user_with_token["token"]),
        peer_headers=_headers(peer_login.token),
    )


def _join_peer(env, **permissions):
    """Add the peer to the server with baseline grants plus ``permissions``."""
    env.modules.servers.add_member(env.server.id, env.peer.id)
    role = env.modules.servers.create_role(
        env.owner.id,
        env.server.id,
        f"Thread Peer {uuid.uuid4().hex[:6]}",
        permissions={"channels.view": True, "messages.send": True, **permissions},
    )
    env.modules.servers.assign_role(env.owner.id, env.server.id, env.peer.id, role.id)
    return role


def _send_channel_message(env, content="parent message", headers=None) -> dict:
    response = env.client.post(
        f"/api/v1/channels/{env.channel.id}/messages",
        headers=headers or env.owner_headers,
        json={"content": content},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _create_thread(env, parent_message_id=None, headers=None, name="lifecycle"):
    body = {"name": name}
    if parent_message_id is not None:
        body["parent_message_id"] = str(parent_message_id)
    return env.client.post(
        f"/api/v1/channels/{env.channel.id}/threads",
        headers=headers or env.owner_headers,
        json=body,
    )


def _reply(env, thread_id, content, headers=None):
    return env.client.post(
        f"/api/v1/threads/{thread_id}/messages",
        headers=headers or env.owner_headers,
        json={"content": content},
    )


def test_create_thread_from_message_requires_permission(thread_env):
    env = thread_env
    parent = _send_channel_message(env)

    # A non-member cannot start a thread in someone else's channel.
    denied = _create_thread(env, parent["id"], headers=env.peer_headers)
    assert denied.status_code == 403, denied.text

    _join_peer(env)
    # A channel-scoped deny overrides the @everyone grant.
    env.modules.servers.set_channel_override(
        env.owner.id,
        env.channel.id,
        "member",
        env.peer.id,
        deny={"threads.create_public": True},
    )
    blocked = _create_thread(env, parent["id"], headers=env.peer_headers)
    assert blocked.status_code == 403, blocked.text
    env.modules.servers.delete_channel_override(
        env.owner.id, env.channel.id, "member", env.peer.id
    )

    created = _create_thread(env, parent["id"], headers=env.peer_headers)
    assert created.status_code == 200, created.text
    thread = created.json()
    assert thread["owner_id"] == str(env.peer.id)
    assert thread["channel_id"] == str(env.channel.id)
    assert thread["parent_message_id"] == parent["id"]
    assert thread["thread_type"] == "public"
    assert thread["state"] == "active"
    assert thread["message_count"] == 0
    assert thread["member_count"] == 1

    # One thread per starter message.
    duplicate = _create_thread(env, parent["id"])
    assert duplicate.status_code == 409, duplicate.text

    # The URL channel must be the message's own channel (fresh starter so the
    # duplicate-thread check above cannot mask the binding check).
    other_parent = _send_channel_message(env, content="other parent")
    wrong_channel = env.client.post(
        f"/api/v1/channels/{env.other_channel.id}/threads",
        headers=env.owner_headers,
        json={"name": "wrong channel", "parent_message_id": other_parent["id"]},
    )
    assert wrong_channel.status_code == 404, wrong_channel.text
    bound = env.client.post(
        f"/api/v1/channels/{env.channel.id}/threads",
        headers=env.owner_headers,
        json={"name": "bound", "parent_message_id": other_parent["id"]},
    )
    assert bound.status_code == 200, bound.text


def test_reply_counts_and_auto_join(thread_env):
    env = thread_env
    _join_peer(env)
    tid = _create_thread(env).json()["id"]

    before = env.client.get("/api/v1/users/@me/threads", headers=env.peer_headers)
    assert before.status_code == 200, before.text
    assert tid not in _thread_ids(before.json())
    # A public thread is visible to channel viewers even before they join.
    visible = env.client.get(f"/api/v1/threads/{tid}", headers=env.peer_headers)
    assert visible.status_code == 200, visible.text

    first = _reply(env, tid, "first reply", headers=env.peer_headers)
    assert first.status_code == 200, first.text

    detail = env.client.get(f"/api/v1/threads/{tid}", headers=env.owner_headers).json()
    assert detail["message_count"] == 1
    # Sending auto-joined the peer.
    assert detail["member_count"] == 2
    assert detail["last_message_at"] is not None

    joined = env.client.get("/api/v1/users/@me/threads", headers=env.peer_headers)
    assert tid in _thread_ids(joined.json())

    second = _reply(env, tid, "second reply", headers=env.peer_headers)
    assert second.status_code == 200, second.text
    detail = env.client.get(f"/api/v1/threads/{tid}", headers=env.owner_headers).json()
    # A second reply counts a message but not another member.
    assert detail["message_count"] == 2
    assert detail["member_count"] == 2

    messages = env.client.get(
        f"/api/v1/threads/{tid}/messages", headers=env.owner_headers
    ).json()
    assert [message["content"] for message in messages] == [
        "second reply",
        "first reply",
    ]
    assert all(isinstance(message["id"], str) for message in messages)

    members = env.client.get(
        f"/api/v1/threads/{tid}/members", headers=env.owner_headers
    ).json()
    assert {member["user_id"] for member in members} == {
        str(env.owner.id),
        str(env.peer.id),
    }


def test_membership_join_leave_and_owner_guard(thread_env):
    env = thread_env
    _join_peer(env)
    tid = _create_thread(env).json()["id"]

    joined = env.client.post(f"/api/v1/threads/{tid}/join", headers=env.peer_headers)
    assert joined.status_code == 200, joined.text
    assert joined.json()["member"]["user_id"] == str(env.peer.id)

    # Joining twice is an idempotent success on the route.
    again = env.client.post(f"/api/v1/threads/{tid}/join", headers=env.peer_headers)
    assert again.status_code == 200, again.text
    assert again.json()["success"] is True

    detail = env.client.get(f"/api/v1/threads/{tid}", headers=env.owner_headers).json()
    assert detail["member_count"] == 2

    left = env.client.post(f"/api/v1/threads/{tid}/leave", headers=env.peer_headers)
    assert left.status_code == 200, left.text
    assert left.json()["success"] is True
    detail = env.client.get(f"/api/v1/threads/{tid}", headers=env.owner_headers).json()
    assert detail["member_count"] == 1
    after_leave = env.client.get("/api/v1/users/@me/threads", headers=env.peer_headers)
    assert tid not in _thread_ids(after_leave.json())

    # Leaving twice is an idempotent success too.
    left_again = env.client.post(
        f"/api/v1/threads/{tid}/leave", headers=env.peer_headers
    )
    assert left_again.status_code == 200, left_again.text

    # The owner cannot orphan their own thread.
    owner_leave = env.client.post(
        f"/api/v1/threads/{tid}/leave", headers=env.owner_headers
    )
    assert owner_leave.status_code == 403, owner_leave.text

    added = env.client.post(
        f"/api/v1/threads/{tid}/members/{env.peer.id}", headers=env.owner_headers
    )
    assert added.status_code == 200, added.text
    assert added.json()["member"]["user_id"] == str(env.peer.id)

    removed = env.client.delete(
        f"/api/v1/threads/{tid}/members/{env.peer.id}", headers=env.owner_headers
    )
    assert removed.status_code == 200, removed.text
    removed_again = env.client.delete(
        f"/api/v1/threads/{tid}/members/{env.peer.id}", headers=env.owner_headers
    )
    assert removed_again.status_code == 200, removed_again.text


def test_archive_unarchive_visibility_and_lock(thread_env):
    env = thread_env
    _join_peer(env)
    tid = _create_thread(env).json()["id"]

    denied = env.client.post(f"/api/v1/threads/{tid}/archive", headers=env.peer_headers)
    assert denied.status_code == 403, denied.text

    archived = env.client.post(
        f"/api/v1/threads/{tid}/archive", headers=env.owner_headers
    )
    assert archived.status_code == 200, archived.text
    archived_body = archived.json()
    assert archived_body["state"] == "archived"
    assert archived_body["archived_at"] is not None

    active = env.client.get(
        f"/api/v1/channels/{env.channel.id}/threads", headers=env.owner_headers
    ).json()
    assert tid not in _thread_ids(active)
    archived_list = env.client.get(
        f"/api/v1/channels/{env.channel.id}/threads/archived", headers=env.owner_headers
    ).json()
    assert tid in _thread_ids(archived_list)
    mine = env.client.get("/api/v1/users/@me/threads", headers=env.owner_headers).json()
    assert tid not in _thread_ids(mine)

    # Archived threads stay readable but refuse replies.
    detail = env.client.get(f"/api/v1/threads/{tid}", headers=env.owner_headers)
    assert detail.status_code == 200, detail.text
    assert detail.json()["state"] == "archived"
    refused = _reply(env, tid, "too late")
    assert refused.status_code == 409, refused.text

    denied_unarchive = env.client.post(
        f"/api/v1/threads/{tid}/unarchive", headers=env.peer_headers
    )
    assert denied_unarchive.status_code == 403, denied_unarchive.text
    unarchived = env.client.post(
        f"/api/v1/threads/{tid}/unarchive", headers=env.owner_headers
    )
    assert unarchived.status_code == 200, unarchived.text
    assert unarchived.json()["state"] == "active"
    assert unarchived.json()["archived_at"] is None
    active = env.client.get(
        f"/api/v1/channels/{env.channel.id}/threads", headers=env.owner_headers
    ).json()
    assert tid in _thread_ids(active)
    archived_list = env.client.get(
        f"/api/v1/channels/{env.channel.id}/threads/archived", headers=env.owner_headers
    ).json()
    assert tid not in _thread_ids(archived_list)

    locked = env.client.post(f"/api/v1/threads/{tid}/lock", headers=env.owner_headers)
    assert locked.status_code == 200, locked.text
    assert locked.json()["locked"] is True
    peer_refused = _reply(env, tid, "locked out", headers=env.peer_headers)
    assert peer_refused.status_code == 409, peer_refused.text
    # A manager can still post in a locked thread.
    owner_allowed = _reply(env, tid, "manager override")
    assert owner_allowed.status_code == 200, owner_allowed.text

    unlocked = env.client.post(
        f"/api/v1/threads/{tid}/unlock", headers=env.owner_headers
    )
    assert unlocked.status_code == 200, unlocked.text
    assert unlocked.json()["locked"] is False


def test_delete_thread_tombstones_but_keeps_messages(thread_env):
    env = thread_env
    _join_peer(env)
    parent = _send_channel_message(env)
    tid = _create_thread(env, parent["id"]).json()["id"]
    reply = _reply(env, tid, "survives the thread")
    assert reply.status_code == 200, reply.text
    reply_id = reply.json()["id"]

    denied = env.client.delete(f"/api/v1/threads/{tid}", headers=env.peer_headers)
    assert denied.status_code == 403, denied.text

    deleted = env.client.delete(f"/api/v1/threads/{tid}", headers=env.owner_headers)
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["success"] is True

    assert (
        env.client.get(f"/api/v1/threads/{tid}", headers=env.owner_headers).status_code
        == 404
    )
    assert (
        env.client.get(
            f"/api/v1/threads/{tid}/messages", headers=env.owner_headers
        ).status_code
        == 403
    )
    active = env.client.get(
        f"/api/v1/channels/{env.channel.id}/threads", headers=env.owner_headers
    ).json()
    assert tid not in _thread_ids(active)

    # DELETE is a tombstone, not a cascade: the thread row is marked deleted,
    # but its message links and the underlying messages stay.
    thread_row = env.db.fetch_one(
        "SELECT deleted, parent_message_id FROM thread_threads WHERE id = ?",
        (int(tid),),
    )
    assert thread_row["deleted"] == 1
    assert thread_row["parent_message_id"] == int(parent["id"])
    links = env.db.fetch_all(
        "SELECT message_id FROM thread_messages WHERE thread_id = ?", (int(tid),)
    )
    assert [link["message_id"] for link in links] == [int(reply_id)]
    message_row = env.db.fetch_one(
        "SELECT deleted FROM msg_messages WHERE id = ?", (int(reply_id),)
    )
    assert message_row is not None
    assert message_row["deleted"] == 0
    # The parent-channel message is untouched as well.
    parent_read = env.client.get(
        f"/api/v1/channels/{env.channel.id}/messages/{parent['id']}",
        headers=env.owner_headers,
    )
    assert parent_read.status_code == 200, parent_read.text


def test_parent_message_deletion_unlinks_thread(thread_env):
    env = thread_env
    parent = _send_channel_message(env)
    tid = _create_thread(env, parent["id"]).json()["id"]

    deleted = env.client.delete(
        f"/api/v1/channels/{env.channel.id}/messages/{parent['id']}",
        headers=env.owner_headers,
    )
    assert deleted.status_code == 200, deleted.text

    detail = env.client.get(f"/api/v1/threads/{tid}", headers=env.owner_headers)
    assert detail.status_code == 200, detail.text
    assert detail.json()["parent_message_id"] is None
    active = env.client.get(
        f"/api/v1/channels/{env.channel.id}/threads", headers=env.owner_headers
    ).json()
    assert tid in _thread_ids(active)

    # A deleted starter message cannot spawn another thread.
    again = _create_thread(env, parent["id"])
    assert again.status_code == 404, again.text


def test_deleting_a_thread_reply_resyncs_counters(thread_env):
    env = thread_env
    tid = _create_thread(env).json()["id"]
    kept = _reply(env, tid, "keep me")
    assert kept.status_code == 200, kept.text
    dropped = _reply(env, tid, "drop me")
    assert dropped.status_code == 200, dropped.text
    dropped_id = dropped.json()["id"]

    conversation_id = env.db.fetch_one(
        "SELECT conversation_id FROM thread_threads WHERE id = ?", (int(tid),)
    )["conversation_id"]

    deleted = env.client.delete(
        f"/api/v1/channels/{conversation_id}/messages/{dropped_id}",
        headers=env.owner_headers,
    )
    assert deleted.status_code == 200, deleted.text

    detail = env.client.get(f"/api/v1/threads/{tid}", headers=env.owner_headers).json()
    assert detail["message_count"] == 1
    messages = env.client.get(
        f"/api/v1/threads/{tid}/messages", headers=env.owner_headers
    ).json()
    assert [message["message_id"] for message in messages] == [kept.json()["id"]]
    links = env.db.fetch_all(
        "SELECT message_id FROM thread_messages WHERE thread_id = ?", (int(tid),)
    )
    assert [link["message_id"] for link in links] == [int(kept.json()["id"])]


def test_private_thread_membership_and_visibility(thread_env):
    env = thread_env
    _join_peer(env)

    created = env.client.post(
        f"/api/v1/channels/{env.channel.id}/threads",
        headers=env.owner_headers,
        json={"name": "private lifecycle", "thread_type": "private"},
    )
    assert created.status_code == 200, created.text
    tid = created.json()["id"]
    assert created.json()["thread_type"] == "private"

    # A server member who is not a thread member cannot see or self-join.
    hidden = env.client.get(f"/api/v1/threads/{tid}", headers=env.peer_headers)
    assert hidden.status_code == 404, hidden.text
    refused_join = env.client.post(
        f"/api/v1/threads/{tid}/join", headers=env.peer_headers
    )
    assert refused_join.status_code == 403, refused_join.text

    added = env.client.post(
        f"/api/v1/threads/{tid}/members/{env.peer.id}", headers=env.owner_headers
    )
    assert added.status_code == 200, added.text
    visible = env.client.get(f"/api/v1/threads/{tid}", headers=env.peer_headers)
    assert visible.status_code == 200, visible.text
    replied = _reply(env, tid, "inside the private thread", headers=env.peer_headers)
    assert replied.status_code == 200, replied.text

    left = env.client.post(f"/api/v1/threads/{tid}/leave", headers=env.peer_headers)
    assert left.status_code == 200, left.text
    hidden_again = env.client.get(f"/api/v1/threads/{tid}", headers=env.peer_headers)
    assert hidden_again.status_code == 404, hidden_again.text


def test_thread_read_view_is_scoped_per_thread(thread_env):
    """Reading a thread is scoped to that thread's own message set.

    Thread read state is tracked on the thread's own messaging conversation
    (``thread_members.last_read_message_id`` has no reader or writer), so the
    observable read contract is: a thread's message page never mixes in
    replies from a sibling thread, and the cursor pair pages within it.
    """
    env = thread_env
    _join_peer(env)
    first_tid = _create_thread(env, name="first").json()["id"]
    second_tid = _create_thread(env, name="second").json()["id"]

    one = _reply(env, first_tid, "first thread one")
    two = _reply(env, first_tid, "first thread two")
    _other = _reply(env, second_tid, "second thread only")
    assert one.status_code == two.status_code == 200

    messages = env.client.get(
        f"/api/v1/threads/{first_tid}/messages", headers=env.owner_headers
    ).json()
    assert [message["content"] for message in messages] == [
        "first thread two",
        "first thread one",
    ]

    newer = env.client.get(
        f"/api/v1/threads/{first_tid}/messages",
        headers=env.owner_headers,
        params={"after_id": one.json()["id"]},
    )
    assert newer.status_code == 200, newer.text
    assert [message["content"] for message in newer.json()] == ["first thread two"]

    older = env.client.get(
        f"/api/v1/threads/{first_tid}/messages",
        headers=env.owner_headers,
        params={"before_id": two.json()["id"]},
    )
    assert older.status_code == 200, older.text
    assert [message["content"] for message in older.json()] == ["first thread one"]


@pytest.fixture
def thread_event_spy(monkeypatch):
    """Capture the THREAD_* emitters the thread routes call."""
    import src.api.routes.threads as threads_route

    captured = {"create": [], "update": [], "delete": []}
    monkeypatch.setattr(threads_route, "emit_thread_create", captured["create"].append)
    monkeypatch.setattr(threads_route, "emit_thread_update", captured["update"].append)
    monkeypatch.setattr(
        threads_route,
        "emit_thread_delete",
        lambda *args, **kwargs: captured["delete"].append((args, kwargs)),
    )
    return captured


def test_gateway_events_for_lifecycle_transitions(thread_env, thread_event_spy):
    env = thread_env
    _join_peer(env)
    spy = thread_event_spy

    created = _create_thread(env)
    assert created.status_code == 200, created.text
    tid = created.json()["id"]
    assert len(spy["create"]) == 1
    payload = spy["create"][0]
    assert payload["id"] == tid
    assert payload["parent_id"] == str(env.channel.id)
    assert payload["guild_id"] == str(env.server.id)
    assert payload["thread_type"] == "public"
    assert spy["update"] == []

    renamed = env.client.patch(
        f"/api/v1/threads/{tid}",
        headers=env.owner_headers,
        json={"name": "renamed"},
    )
    assert renamed.status_code == 200, renamed.text
    assert spy["update"][-1]["name"] == "renamed"

    env.client.post(f"/api/v1/threads/{tid}/archive", headers=env.owner_headers)
    assert spy["update"][-1]["state"] == "archived"
    env.client.post(f"/api/v1/threads/{tid}/unarchive", headers=env.owner_headers)
    assert spy["update"][-1]["state"] == "active"
    env.client.post(f"/api/v1/threads/{tid}/lock", headers=env.owner_headers)
    assert spy["update"][-1]["locked"] is True
    env.client.post(f"/api/v1/threads/{tid}/unlock", headers=env.owner_headers)
    assert spy["update"][-1]["locked"] is False

    # Membership and reply transitions emit no THREAD_* event.
    counts = {key: len(value) for key, value in spy.items()}
    env.client.post(f"/api/v1/threads/{tid}/join", headers=env.peer_headers)
    env.client.post(f"/api/v1/threads/{tid}/leave", headers=env.peer_headers)
    _reply(env, tid, "no thread event")
    assert {key: len(value) for key, value in spy.items()} == counts

    deleted = env.client.delete(f"/api/v1/threads/{tid}", headers=env.owner_headers)
    assert deleted.status_code == 200, deleted.text
    assert len(spy["delete"]) == 1
    args, kwargs = spy["delete"][0]
    assert args == (int(tid),)
    assert kwargs["guild_id"] == env.server.id
    assert kwargs["parent_id"] == env.channel.id
