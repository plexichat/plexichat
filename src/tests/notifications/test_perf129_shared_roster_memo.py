"""PERF-129: one roster read per fan-out across every roster-based mention kind.

``create_notifications`` expands a self-channel ``<#this-channel>`` mention and
an ``@everyone`` mention with the same ``get_server_members`` roster. Each
branch kept its own request-local cache, so a single message carrying both
mention kinds (or repeating either) read the identical roster more than once.
Both branches now share one lazy memo. Tests use call-count and value
assertions only -- no wall-clock timing.
"""

import types

import pytest

from src.core.notifications.manager import creator as creator_mod
from src.core.notifications.models import MentionType

AUTHOR = 9
SERVER = 600
CHANNEL = 500
MEMBERS = [700, 701, 702]


class _CreatorHarness(creator_mod.NotificationCreatorMixin):
    """Just enough of the manager to drive ``create_notifications``."""

    def __init__(self, validated, settings=None):
        self._validated = validated
        self._db = object()
        self._relationships = object()
        self._presence = None
        self._config = {}
        self._settings = settings or {}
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
        return self._settings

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
def test_roster_read_once_across_all_roster_mention_kinds(_roster_spy):
    validated = [
        _mention(MentionType.CHANNEL, CHANNEL),
        _mention(MentionType.EVERYONE, None),
        _mention(MentionType.CHANNEL, CHANNEL),
        _mention(MentionType.EVERYONE, None),
    ]
    creator = _CreatorHarness(validated)

    result = _run(creator)

    assert _roster_spy == [SERVER]
    assert result == ["sentinel"]
    assert len(creator.bulk_calls) == 1
    assert sorted(creator.bulk_calls[0]["user_ids"]) == sorted(MEMBERS)


@pytest.mark.notifications
def test_per_recipient_filtering_preserved_with_shared_memo(monkeypatch, _roster_spy):
    # Author is excluded by the fan-out; a blocked member is excluded too; an
    # explicit suppress_everyone opt-out is honoured for the mass-ping audience.
    monkeypatch.setattr(
        creator_mod, "get_blocked_user_ids", lambda *a, **k: {701}
    )
    settings = {700: types.SimpleNamespace(suppress_everyone=True, suppress_roles=False)}
    validated = [
        _mention(MentionType.CHANNEL, CHANNEL),
        _mention(MentionType.EVERYONE, None),
    ]
    creator = _CreatorHarness(validated, settings=settings)

    _run(creator)

    assert _roster_spy == [SERVER]
    assert creator.bulk_calls[0]["user_ids"] == [702]


@pytest.mark.notifications
def test_roster_read_is_lazy_and_fail_closed(monkeypatch, _roster_spy):
    # No roster-based mention -> no roster read at all (lazy memo).
    user_only = _CreatorHarness([_mention(MentionType.USER, 555)])
    _run(user_only)
    assert _roster_spy == []

    # A broken roster store still propagates: the memo never swallows the
    # failure into a fail-open "everyone may be notified" result.
    def _boom(db, server_id):
        raise RuntimeError("roster store down")

    monkeypatch.setattr(creator_mod, "get_server_members", _boom)
    harness = _CreatorHarness([_mention(MentionType.EVERYONE, None)])
    with pytest.raises(RuntimeError, match="roster store down"):
        _run(harness)
