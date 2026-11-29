"""A message with several @here mentions scans the online roster only once.

``create_notifications`` memoises the full-server roster for @everyone and
self-channel mentions, but the @here branch still called
``get_online_members`` once per mention. Several ``@here`` tokens in one
message therefore issued the same full online-roster scan repeatedly. The
online roster is now resolved once per fan-out, keyed by server id. These
regressions assert call counts and values only -- no wall-clock timing.
"""

import types

import pytest

from src.core.notifications.manager import creator as creator_mod
from src.core.notifications.models import MentionType

AUTHOR = 9
SERVER = 600
CHANNEL = 500
ONLINE = [700, 701, 702]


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
def _online_spy(monkeypatch):
    calls = []

    def _get_online_members(presence, db, server_id):
        calls.append(int(server_id))
        return list(ONLINE)

    monkeypatch.setattr(creator_mod, "get_online_members", _get_online_members)
    monkeypatch.setattr(creator_mod, "get_blocked_user_ids", lambda *a, **k: set())
    monkeypatch.setattr(creator_mod, "truncate_content", lambda content, cfg: content)
    return calls


def _run(creator):
    return creator.create_notifications(
        message_id=12345,
        author_id=AUTHOR,
        conversation_id=999,
        content="hi",
        server_id=SERVER,
        channel_id=CHANNEL,
    )


@pytest.mark.notifications
def test_online_roster_read_once_for_repeated_here_mentions(_online_spy):
    validated = [
        _mention(MentionType.HERE, None),
        _mention(MentionType.HERE, None),
        _mention(MentionType.HERE, None),
    ]
    creator = _CreatorHarness(validated)

    result = _run(creator)

    # Three @here mentions used to issue three full online-roster scans;
    # one fan-out now reads the identical roster just once.
    assert _online_spy == [SERVER]
    assert result == ["sentinel"]
    assert len(creator.bulk_calls) == 1
    assert sorted(creator.bulk_calls[0]["user_ids"]) == sorted(ONLINE)
    assert all(
        t == MentionType.HERE
        for t in creator.bulk_calls[0]["mention_types"].values()
    )


@pytest.mark.notifications
def test_no_online_roster_read_without_here_mention(_online_spy):
    creator = _CreatorHarness([_mention(MentionType.USER, 555)])

    _run(creator)

    assert _online_spy == []
