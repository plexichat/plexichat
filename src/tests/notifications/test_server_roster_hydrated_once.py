"""Call-count regression: the server roster is hydrated once per fan-out.

``NotificationCreatorMixin.create_notifications`` expands a self-channel
mention (``<#this-channel>``) with ``get_server_members`` and expands an
``@everyone`` mention with the same full ``SELECT user_id FROM srv_members``
query. A single message carrying both mention types therefore paid that roster
scan twice. The fix memoizes the roster for the duration of one fan-out, keyed
by the server id, so each distinct scope is still read from the source of
truth exactly once and the recipient set is unchanged.

Run with:
    pytest src/tests/notifications/test_server_roster_hydrated_once.py -q -o addopts=
"""

import pytest

from src.core.notifications.manager import creator as creator_mod
from src.core.notifications.models import Mention, MentionType

SERVER_ID = 100
CHANNEL_ID = 5
AUTHOR_ID = 1
MEMBERS = [10, 11, 12]


class _DB:
    def begin_transaction(self):
        import contextlib

        return contextlib.nullcontext(self)

    def rollback(self):
        pass

    def commit(self):
        pass

    def fetch_all(self, sql, params=()):
        return []

    def fetch_one(self, sql, params=()):
        return None


class _Harness(creator_mod.NotificationCreatorMixin):
    """Isolate the fan-out's roster expansion from the rest of the pipeline."""

    def __init__(self, mentions):
        self._db = _DB()
        self._servers = None
        self._relationships = None
        self._presence = None
        self._config = {}
        self._mentions = mentions
        self.created = None

    def parse_mentions(self, content):
        return self._mentions

    def validate_mentions(self, *args, **kwargs):
        return self._mentions

    def _filter_recipients_by_channel_view(self, user_ids, server_id, channel_id):
        return set(user_ids)

    def _get_timestamp(self):
        return 1700000000000

    def get_notification_settings_bulk(self, user_ids, server_id):
        return {}

    def get_channel_overrides_bulk(self, user_ids, channel_id):
        return {}

    def _should_notify_user_optimized(self, *args, **kwargs):
        return True

    def create_notifications_bulk(self, **kwargs):
        self.created = kwargs
        return []


def _mixed_mentions():
    return [
        Mention(
            mention_type=MentionType.CHANNEL,
            target_id=CHANNEL_ID,
            raw_text="<#this-channel>",
            start_pos=0,
            end_pos=14,
        ),
        Mention(
            mention_type=MentionType.EVERYONE,
            target_id=None,
            raw_text="@everyone",
            start_pos=15,
            end_pos=24,
        ),
    ]


@pytest.mark.notifications
def test_server_roster_hydrated_once_per_message(monkeypatch):
    calls = []

    def counting_get_server_members(db, server_id):
        calls.append(server_id)
        return list(MEMBERS)

    monkeypatch.setattr(creator_mod, "get_server_members", counting_get_server_members)
    monkeypatch.setattr(creator_mod, "get_blocked_user_ids", lambda *a, **k: set())
    monkeypatch.setattr(
        creator_mod, "truncate_content", lambda content, config: content
    )

    harness = _Harness(_mixed_mentions())
    harness.create_notifications(
        message_id=1,
        author_id=AUTHOR_ID,
        conversation_id=2,
        content="@everyone <#this-channel>",
        server_id=SERVER_ID,
        channel_id=CHANNEL_ID,
    )

    assert calls == [SERVER_ID], (
        f"server roster was hydrated {len(calls)} times for one message: {calls}"
    )
    assert harness.created is not None
    assert set(harness.created["user_ids"]) == set(MEMBERS)
