"""A failed creator-membership insert must not leave a committed thread row."""

import json

import pytest


def _message_context(threads, owner, member, channel):
    """Create a conversation + message wired to a server channel."""
    conv = threads._messaging.create_group(owner.id, "Conv", [member.id])
    msg = threads._messaging.send_message(owner.id, conv.id, "hello")
    threads._db.execute(
        "UPDATE msg_conversations SET metadata = ? WHERE id = ?",
        (json.dumps({"channel_id": channel.id}), conv.id),
    )
    return msg


def _fail_member_insert(db, monkeypatch):
    """Make only the thread_members INSERT fail, like a mid-write DB error."""
    real_execute = db.execute
    seen = {"member_insert": False}

    def execute(query, params=None, *args, **kwargs):
        if "INSERT INTO thread_members" in query:
            seen["member_insert"] = True
            raise RuntimeError("simulated thread_members insert failure")
        return real_execute(query, params, *args, **kwargs)

    monkeypatch.setattr(db, "execute", execute)
    return seen


def test_create_thread_rolls_back_on_member_insert_failure(
    server_with_channel, monkeypatch
):
    owner, member1, member2, server, channel, servers, threads = server_with_channel
    seen = _fail_member_insert(threads._db, monkeypatch)

    with pytest.raises(RuntimeError, match="simulated thread_members insert failure"):
        threads.create_thread(
            user_id=owner.id, channel_id=channel.id, name="Atomicity Rollback A"
        )

    assert seen["member_insert"] is True
    row = threads._db.fetch_one(
        "SELECT id FROM thread_threads WHERE name = ?", ("Atomicity Rollback A",)
    )
    assert row is None, "thread row survived a failed membership insert"


def test_create_thread_from_message_rolls_back_on_member_insert_failure(
    server_with_channel, monkeypatch
):
    owner, member1, member2, server, channel, servers, threads = server_with_channel
    msg = _message_context(threads, owner, member1, channel)
    seen = _fail_member_insert(threads._db, monkeypatch)

    with pytest.raises(RuntimeError, match="simulated thread_members insert failure"):
        threads.create_thread_from_message(owner.id, msg.id, "Atomicity Rollback B")

    assert seen["member_insert"] is True
    row = threads._db.fetch_one(
        "SELECT id FROM thread_threads WHERE name = ?", ("Atomicity Rollback B",)
    )
    assert row is None, "thread row survived a failed membership insert"
