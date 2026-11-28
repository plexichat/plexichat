"""PERF-104: the notification fan-out resolves the server roster once per message.

A message carrying several channel/@everyone mentions used to issue one
``get_server_members(db, server_id)`` SELECT per mention. All of those mentions
need the identical roster for the same message, so the fan-out now memoises it
for the duration of that one call. These regressions use call-count and value
assertions only -- no wall-clock timing.
"""

import sys
import types

import pytest

from src.core.notifications.manager import creator as creator_mod
from src.core.notifications.models import MentionType


UID = 1
AUTHOR = 9
SERVER = 600
CHANNEL = 500
MEMBERS = [700, 701]


class _CreatorHarness(creator_mod.NotificationCreatorMixin):
    """Just enough of the manager to drive ``create_notifications``."""

    def __init__(self, validated):
        self._validated = validated
        self._db = object()
        self._relationships = object()
        self._presence = None
        self._config = {}
        self.bulk_calls = []

    def parse_mentions(self, content):
        return []

    def validate_mentions(self, author_id, mentions, server_id, channel_id):
        return self._validated

    def _filter_recipients_by_channel_view(self, users, server_id, channel_id):
        return set(users)

    def _filter_recipients_by_conversation(self, users, conversation_id):
        return set(users)

    def _get_timestamp(self):
        return 0

    def get_notification_settings_bulk(self, user_ids, server_id):
        return {}

    def get_channel_overrides_bulk(self, user_ids, channel_id):
        return {}

    def _should_notify_user_optimized(self, *args, **kwargs):
        return True

    def create_notifications_bulk(self, **kwargs):
        self.bulk_calls.append(kwargs)
        return ["sentinel"]


def _mention(kind, target):
    return types.SimpleNamespace(valid=True, mention_type=kind, target_id=target)


@pytest.fixture
def _roster_spy(monkeypatch):
    calls = []

    def _get_server_members(db, server_id):
        calls.append(int(server_id))
        return list(MEMBERS)

    monkeypatch.setattr(creator_mod, "get_server_members", _get_server_members)
    monkeypatch.setattr(creator_mod, "get_blocked_user_ids", lambda *a, **k: set())
    monkeypatch.setattr(creator_mod, "truncate_content", lambda content, cfg: content)
    return calls


@pytest.mark.notifications
def test_roster_resolved_once_for_channel_plus_everyone(_roster_spy):
    validated = [
        _mention(MentionType.CHANNEL, CHANNEL),
        _mention(MentionType.EVERYONE, None),
    ]
    creator = _CreatorHarness(validated)

    result = creator.create_notifications(
        message_id=12345,
        author_id=AUTHOR,
        conversation_id=999,
        content="hi",
        server_id=SERVER,
        channel_id=CHANNEL,
    )

    assert _roster_spy == [SERVER]
    assert result == ["sentinel"]
    assert len(creator.bulk_calls) == 1
    assert sorted(creator.bulk_calls[0]["user_ids"]) == sorted(MEMBERS)
    assert all(
        t == MentionType.CHANNEL
        for t in creator.bulk_calls[0]["mention_types"].values()
    )


@pytest.mark.notifications
def test_roster_resolved_once_for_repeated_channel_mentions(_roster_spy):
    validated = [
        _mention(MentionType.CHANNEL, CHANNEL),
        _mention(MentionType.CHANNEL, CHANNEL),
    ]
    creator = _CreatorHarness(validated)

    creator.create_notifications(
        message_id=12346,
        author_id=AUTHOR,
        conversation_id=999,
        content="hi",
        server_id=SERVER,
        channel_id=CHANNEL,
    )

    assert _roster_spy == [SERVER]
    assert len(creator.bulk_calls) == 1
    assert sorted(creator.bulk_calls[0]["user_ids"]) == sorted(MEMBERS)


@pytest.mark.notifications
def test_no_roster_read_when_no_roster_based_mention(_roster_spy):
    validated = [_mention(MentionType.USER, 555)]
    creator = _CreatorHarness(validated)

    creator.create_notifications(
        message_id=12347,
        author_id=AUTHOR,
        conversation_id=999,
        content="hi",
        server_id=SERVER,
        channel_id=CHANNEL,
    )

    assert _roster_spy == []
