"""Call-count regression: the fan-out's all-member-role verdict is resolved once.

``NotificationCreatorMixin.create_notifications`` calls
``_role_is_everyone_equivalent`` for every ROLE mention. That helper used to
re-run both ``get_role`` and ``role_covers_all_members`` on each call; the
latter issues two full ``srv_members`` count statements (total vs role-covered,
author excluded). A message mentioning the same role more than once therefore
paid for the identical roster scan once per mention.

``validate_mentions`` already memoizes this same verdict per validation call;
the fan-out was the odd surface out. The fan-out now memoizes the role row and
the verdict for the duration of one fan-out, keyed by role id (server and author
are fixed for the call), so each distinct role is still read from the source of
truth exactly once and the recipient set / ``mass_ping_recipients`` audience is
unchanged.

Run with:
    pytest src/tests/notifications/test_fanout_role_everyone_verdict_hydrated_once.py -q -o addopts=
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
    """Isolate the fan-out's ROLE expansion from the rest of the pipeline."""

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


def _role_mentions(*role_ids):
    return [
        Mention(
            mention_type=MentionType.ROLE,
            target_id=rid,
            raw_text=f"<@&{rid}>",
            start_pos=i * 10,
            end_pos=i * 10 + 6,
        )
        for i, rid in enumerate(role_ids)
    ]


def _install_counting_stubs(monkeypatch, roles, covered):
    """Count get_role / role_covers_all_members; keep other fan-out reads inert."""
    role_calls = []
    covers_calls = []

    def counting_get_role(db, role_id):
        role_calls.append(role_id)
        return roles.get(role_id)

    def counting_covers(db, role_id, server_id, author_id):
        covers_calls.append((role_id, server_id, author_id))
        return covered

    monkeypatch.setattr(creator_mod, "get_role", counting_get_role)
    monkeypatch.setattr(creator_mod, "role_covers_all_members", counting_covers)
    monkeypatch.setattr(
        creator_mod,
        "get_role_members_bulk",
        lambda db, ids: {int(rid): list(MEMBERS) for rid in ids},
    )
    monkeypatch.setattr(creator_mod, "get_blocked_user_ids", lambda *a, **k: set())
    monkeypatch.setattr(
        creator_mod, "truncate_content", lambda content, config: content
    )
    return role_calls, covers_calls


@pytest.mark.notifications
def test_repeated_role_verdict_hydrated_once(monkeypatch):
    """Three mentions of one non-default role cost one row read and one scan."""
    roles = {42: {"id": 42, "server_id": SERVER_ID, "is_default": 0, "mentionable": 1}}
    role_calls, covers_calls = _install_counting_stubs(monkeypatch, roles, True)

    harness = _Harness(_role_mentions(42, 42, 42))
    harness.create_notifications(
        message_id=1,
        author_id=AUTHOR_ID,
        conversation_id=2,
        content="<@&42> <@&42> <@&42>",
        server_id=SERVER_ID,
        channel_id=CHANNEL_ID,
    )

    assert role_calls == [42], (
        f"role row was read {len(role_calls)} times for one message: {role_calls}"
    )
    assert covers_calls == [(42, SERVER_ID, AUTHOR_ID)], (
        f"full roster was scanned {len(covers_calls)} times for one message: "
        f"{covers_calls}"
    )
    assert harness.created is not None
    assert set(harness.created["user_ids"]) == set(MEMBERS)


@pytest.mark.notifications
def test_distinct_roles_keep_distinct_verdicts(monkeypatch):
    """The memo is keyed by role id: two roles are still read twice, once each."""
    roles = {
        42: {"id": 42, "server_id": SERVER_ID, "is_default": 0, "mentionable": 1},
        43: {"id": 43, "server_id": SERVER_ID, "is_default": 0, "mentionable": 1},
    }
    role_calls, covers_calls = _install_counting_stubs(monkeypatch, roles, True)

    harness = _Harness(_role_mentions(42, 43, 42, 43))
    harness.create_notifications(
        message_id=1,
        author_id=AUTHOR_ID,
        conversation_id=2,
        content="<@&42> <@&43> <@&42> <@&43>",
        server_id=SERVER_ID,
        channel_id=CHANNEL_ID,
    )

    assert sorted(role_calls) == [42, 43]
    assert sorted(r[0] for r in covers_calls) == [42, 43]
    assert set(harness.created["user_ids"]) == set(MEMBERS)


@pytest.mark.notifications
def test_default_role_skips_roster_scan(monkeypatch):
    """A default (@everyone) role still short-circuits to True after one read."""
    roles = {42: {"id": 42, "server_id": SERVER_ID, "is_default": 1, "mentionable": 1}}
    role_calls, covers_calls = _install_counting_stubs(monkeypatch, roles, True)

    harness = _Harness(_role_mentions(42, 42))
    harness.create_notifications(
        message_id=1,
        author_id=AUTHOR_ID,
        conversation_id=2,
        content="<@&42> <@&42>",
        server_id=SERVER_ID,
        channel_id=CHANNEL_ID,
    )

    assert role_calls == [42]
    assert covers_calls == [], "default role must not pay for a roster scan"
    assert set(harness.created["user_ids"]) == set(MEMBERS)
