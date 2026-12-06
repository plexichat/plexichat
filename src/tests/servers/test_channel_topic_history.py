"""Channel topic history: recording, reading, bounding and erasure.

Pins the contracts of the history appended from the existing channel-update
path: every real topic change is recorded with its author and timestamp,
clearing is recorded as an empty entry, unchanged writes are not duplicated,
reads are clamped and permission-scoped, the stored history is pruned, and
both server and account erasure remove the rows.
"""

import pytest

from src.core.erasure import purge_server_recursive, purge_user_personal_rows
from src.core.servers.exceptions import ChannelNotFoundError
from src.core.servers.handlers import channel_handler as channel_handler_module
from src.core.servers.handlers.channel_handler import (
    MAX_TOPIC_HISTORY_ENTRIES,
    MAX_TOPIC_HISTORY_READ,
)


def _rows(db, channel_id):
    return db.fetch_all(
        "SELECT * FROM srv_channel_topic_history WHERE channel_id = ? "
        "ORDER BY changed_at DESC, id DESC",
        (channel_id,),
    )


class TestRecordTopicHistory:
    def test_records_changes_newest_first_with_author(self, fresh_server_tuple):
        server, owner, servers = fresh_server_tuple
        channel = servers.create_channel(owner.id, server.id, "topic-history")

        servers.update_channel(owner.id, channel.id, topic="first topic")
        servers.update_channel(owner.id, channel.id, topic="second topic")

        entries = servers.get_channel_topic_history(owner.id, channel.id)
        assert [entry.topic for entry in entries] == ["second topic", "first topic"]
        assert all(int(entry.changed_by) == int(owner.id) for entry in entries)
        assert all(entry.changed_at > 0 for entry in entries)

    def test_clearing_topic_is_recorded_as_empty_entry(self, fresh_server_tuple):
        server, owner, servers = fresh_server_tuple
        channel = servers.create_channel(owner.id, server.id, "topic-history")

        servers.update_channel(owner.id, channel.id, topic="something")
        servers.update_channel(owner.id, channel.id, topic="")

        entries = servers.get_channel_topic_history(owner.id, channel.id)
        assert entries[0].topic == ""
        assert entries[1].topic == "something"

    def test_unchanged_topic_is_not_recorded_twice(self, fresh_server_tuple):
        server, owner, servers = fresh_server_tuple
        channel = servers.create_channel(owner.id, server.id, "topic-history")

        servers.update_channel(owner.id, channel.id, topic="same")
        servers.update_channel(owner.id, channel.id, topic="same")

        assert len(_rows(servers._db, channel.id)) == 1

    def test_non_topic_update_does_not_record_history(self, fresh_server_tuple):
        server, owner, servers = fresh_server_tuple
        channel = servers.create_channel(owner.id, server.id, "topic-history")

        servers.update_channel(owner.id, channel.id, slowmode_seconds=5)

        assert _rows(servers._db, channel.id) == []

    def test_repeated_topic_alongside_other_change_records_once(
        self, fresh_server_tuple
    ):
        server, owner, servers = fresh_server_tuple
        channel = servers.create_channel(owner.id, server.id, "topic-history")
        servers.update_channel(owner.id, channel.id, topic="kept")

        # The topic is re-sent unchanged while the name actually changes: the
        # update statement runs, but no duplicate topic entry may be written.
        servers.update_channel(owner.id, channel.id, name="renamed", topic="kept")

        rows = _rows(servers._db, channel.id)
        assert len(rows) == 1


class TestReadTopicHistory:
    def test_limit_is_clamped_to_cap(self, fresh_server_tuple):
        server, owner, servers = fresh_server_tuple
        channel = servers.create_channel(owner.id, server.id, "topic-history")
        for index in range(MAX_TOPIC_HISTORY_READ + 3):
            servers.update_channel(owner.id, channel.id, topic=f"topic-{index}")

        entries = servers.get_channel_topic_history(owner.id, channel.id, 999)
        assert len(entries) == MAX_TOPIC_HISTORY_READ
        # Newest first.
        assert entries[0].topic == f"topic-{MAX_TOPIC_HISTORY_READ + 2}"

    def test_limit_below_one_is_clamped_up(self, fresh_server_tuple):
        server, owner, servers = fresh_server_tuple
        channel = servers.create_channel(owner.id, server.id, "topic-history")
        servers.update_channel(owner.id, channel.id, topic="a")
        servers.update_channel(owner.id, channel.id, topic="b")

        entries = servers.get_channel_topic_history(owner.id, channel.id, 0)
        assert len(entries) == 1
        assert entries[0].topic == "b"

    def test_non_viewer_gets_not_found(self, server_manager, two_users):
        owner, outsider = two_users
        server = server_manager.create_server(owner.id, "Test Server")
        channel = server_manager.create_channel(owner.id, server.id, "topic-history")

        with pytest.raises(ChannelNotFoundError):
            server_manager.get_channel_topic_history(outsider.id, channel.id)

    def test_missing_channel_gets_not_found(self, fresh_server_tuple):
        _, owner, servers = fresh_server_tuple

        with pytest.raises(ChannelNotFoundError):
            servers.get_channel_topic_history(owner.id, 999999999999)


class TestTopicHistoryBounds:
    def test_stored_history_is_pruned_to_bound(
        self, fresh_server_tuple, monkeypatch
    ):
        server, owner, servers = fresh_server_tuple
        channel = servers.create_channel(owner.id, server.id, "topic-history")
        monkeypatch.setattr(
            channel_handler_module, "MAX_TOPIC_HISTORY_ENTRIES", 5
        )

        for index in range(8):
            servers.update_channel(owner.id, channel.id, topic=f"topic-{index}")

        rows = _rows(servers._db, channel.id)
        assert len(rows) == 5
        entries = servers.get_channel_topic_history(owner.id, channel.id)
        assert [entry.topic for entry in entries] == [
            "topic-7",
            "topic-6",
            "topic-5",
            "topic-4",
            "topic-3",
        ]

    def test_default_bound_is_documented_constant(self):
        assert MAX_TOPIC_HISTORY_ENTRIES >= MAX_TOPIC_HISTORY_READ


class TestTopicHistoryErasure:
    def test_server_purge_removes_history(self, fresh_server_tuple, db):
        server, owner, servers = fresh_server_tuple
        channel = servers.create_channel(owner.id, server.id, "topic-history")
        servers.update_channel(owner.id, channel.id, topic="secret")

        purge_server_recursive(db, server.id)

        assert _rows(db, channel.id) == []

    def test_user_erasure_removes_authored_history(self, fresh_server_tuple, db):
        server, owner, servers = fresh_server_tuple
        channel = servers.create_channel(owner.id, server.id, "topic-history")
        servers.update_channel(owner.id, channel.id, topic="authored")

        purge_user_personal_rows(db, owner.id)

        assert _rows(db, channel.id) == []
