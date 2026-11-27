"""A failed override cleanup must not leave a half-deleted channel.

``ChannelCRUDMixin.delete_channel`` tombstoned ``srv_channels`` and then
deleted ``srv_channel_overrides`` / tombstoned the linked conversation as
separate autocommit writes, swallowing failures in the two cleanup steps.
A failure in a cleanup step returned (or raised) with the channel already
tombstoned but its permission overrides still live -- stale access after a
delete. All three writes must land in ONE transaction.
"""

import sqlite3

import pytest

pytestmark = [pytest.mark.security, pytest.mark.servers]


def _seed_override(db, channel_id):
    db.execute(
        "INSERT INTO srv_channel_overrides "
        "(channel_id, target_type, target_id, allow, deny, created_at, updated_at) "
        "VALUES (?, 'role', 1, NULL, NULL, 1, 1)",
        (channel_id,),
    )


def test_failed_override_cleanup_rolls_back_channel_tombstone(
    fresh_server, test_db, monkeypatch
):
    server, owner, servers = fresh_server
    channel = servers.create_channel(
        owner.id, server.id, "doomed", channel_type=servers.ChannelType.TEXT
    )
    _seed_override(test_db, channel.id)

    real_execute = test_db.execute

    def fail_on_override_delete(sql, params=None, **kwargs):
        if "DELETE FROM srv_channel_overrides" in " ".join(sql.split()):
            raise sqlite3.OperationalError("simulated override cleanup failure")
        return real_execute(sql, params, **kwargs)

    monkeypatch.setattr(test_db, "execute", fail_on_override_delete)

    with pytest.raises(sqlite3.OperationalError, match="override cleanup"):
        servers.delete_channel(owner.id, channel.id)

    # The failed delete must be atomic: the channel tombstone is rolled back
    # and the override that would have granted stale access is still present.
    row = test_db.fetch_one(
        "SELECT deleted FROM srv_channels WHERE id = ?", (channel.id,)
    )
    assert row["deleted"] == 0
    overrides = test_db.fetch_one(
        "SELECT COUNT(*) AS count FROM srv_channel_overrides WHERE channel_id = ?",
        (channel.id,),
    )
    assert overrides["count"] == 1


def test_channel_delete_still_commits_tombstone_and_cleanup(fresh_server, test_db):
    server, owner, servers = fresh_server
    channel = servers.create_channel(
        owner.id, server.id, "doomed2", channel_type=servers.ChannelType.TEXT
    )
    conv_id = channel.conversation_id
    _seed_override(test_db, channel.id)

    assert servers.delete_channel(owner.id, channel.id) is True

    row = test_db.fetch_one(
        "SELECT deleted FROM srv_channels WHERE id = ?", (channel.id,)
    )
    assert row["deleted"] == 1
    overrides = test_db.fetch_one(
        "SELECT COUNT(*) AS count FROM srv_channel_overrides WHERE channel_id = ?",
        (channel.id,),
    )
    assert overrides["count"] == 0
    conv = test_db.fetch_one(
        "SELECT deleted FROM msg_conversations WHERE id = ?", (conv_id,)
    )
    assert conv["deleted"] == 1
