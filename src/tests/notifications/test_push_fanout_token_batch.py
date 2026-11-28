"""Regression: the notification push fan-out hydrates device tokens in bulk.

``deliver_push_notifications`` used to call ``manager.send_push`` once per
recipient, and ``send_push`` issued one ``SELECT * FROM push_tokens WHERE
user_id = ?`` per call. A role/@everyone mention therefore paid one token read
per recipient (up to PUSH_DELIVERY_BATCH_LIMIT per batch), with no bounded
batch. The fan-out now prefetches tokens with one bounded ``IN (...)`` pass and
hands each user only their own devices; the scalar path is unchanged.
"""

import sqlite3
from types import SimpleNamespace

import pytest

import src.core.notifications.manager.push as notif_push
from src.core.push.manager.tokens import TokenMixin, _PUSH_TOKEN_BULK_CHUNK

pytestmark = pytest.mark.unit

_SCHEMA = """
CREATE TABLE push_tokens (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    token TEXT,
    p256dh TEXT,
    auth TEXT,
    platform TEXT,
    token_index TEXT
);
"""


class _CountingDB:
    """Real SQLite store that records every read issued through it."""

    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)
        self.queries = []

    def fetch_all(self, sql, params=()):
        self.queries.append((" ".join(sql.split()), tuple(params)))
        return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def execute(self, sql, params=()):
        return self.conn.execute(sql, params)


class _TokenReader(TokenMixin):
    def __init__(self, db):
        self._db = db


class _PushManager:
    def __init__(self, reader, *, bulk=True):
        self._reader = reader
        self._bulk = bulk
        self.sent = []
        self.scalar_lookups = []

    def get_user_tokens_bulk(self, user_ids):
        return self._reader.get_user_tokens_bulk(user_ids)

    def get_user_tokens(self, user_id, platform=None):
        self.scalar_lookups.append(user_id)
        return self._reader.get_user_tokens(user_id, platform)

    def send_push(self, **kwargs):
        self.sent.append(kwargs)
        return 1


class _Harness(notif_push.PushMixin):
    """Isolate the fan-out's token resolution from the rest of the pipeline."""

    def __init__(self, manager):
        self._manager = manager

    def _get_push_manager(self):
        return self._manager

    def _get_push_sender_names(self, author_ids):
        return {}

    def _get_push_unread_mention_counts(self, user_ids):
        return {}

    def _build_push_payload(self, notification, *, sender_name, badge_count):
        return SimpleNamespace(
            user_id=notification.user_id,
            title="t",
            body="b",
            data={"notification_id": str(notification.id)},
            badge_count=badge_count,
            sound="default",
            priority="high",
        )


def _seed(db, user_id, devices=1):
    for i in range(devices):
        db.execute(
            "INSERT INTO push_tokens (user_id, token, platform) VALUES (?, ?, ?)",
            (user_id, "PLAIN:u%d-d%d" % (user_id, i), "android"),
        )


def _notifications(user_ids):
    return [
        SimpleNamespace(id=1000 + uid, user_id=uid, author_id=1) for uid in user_ids
    ]


def test_bulk_token_lookup_uses_bounded_in_chunks():
    """Many recipients (and repeated ids) cost O(ceil(N/chunk)) reads."""
    db = _CountingDB()
    reader = _TokenReader(db)
    users = list(range(1, 2 * _PUSH_TOKEN_BULK_CHUNK + 8))
    for uid in users:
        _seed(db, uid)

    by_user = reader.get_user_tokens_bulk(users + users[:5])

    assert set(by_user) == set(users)
    assert all(len(v) == 1 for v in by_user.values())
    assert len(db.queries) == 3, db.queries
    for sql, params in db.queries:
        assert "user_id IN (" in sql
        assert sql.count("?") <= _PUSH_TOKEN_BULK_CHUNK
        assert len(params) <= _PUSH_TOKEN_BULK_CHUNK
    # Strict per-user keying: no recipient sees another user's device.
    for uid in users:
        assert by_user[uid][0]["token"] == "u%d-d0" % uid


def test_fanout_hydrates_all_recipient_tokens_with_one_query():
    """8 recipients cost one token read, not eight."""
    db = _CountingDB()
    for uid in range(1, 9):
        _seed(db, uid, devices=2)
    manager = _PushManager(_TokenReader(db))
    harness = _Harness(manager)

    delivered = harness.deliver_push_notifications(_notifications(range(1, 9)))

    assert delivered == 8
    token_queries = [q for q in db.queries if "FROM push_tokens" in q[0]]
    assert len(token_queries) == 1, token_queries
    assert manager.scalar_lookups == [], "fan-out must not fall back per recipient"
    by_user = {s["user_id"]: s.get("tokens") for s in manager.sent}
    assert set(by_user) == set(range(1, 9))
    for uid, tokens in by_user.items():
        assert [t["token"] for t in tokens] == [
            "u%d-d0" % uid,
            "u%d-d1" % uid,
        ]


def test_fanout_keeps_scalar_fallback_flag_for_legacy_managers():
    """Without a bulk resolver the fan-out passes tokens=None, the scalar signal.

    ``send_push`` reads ``tokens=None`` as "do your own lookup"; the fan-out
    must not fabricate an empty list, which would silently drop every push for
    a manager that predates the bulk API.
    """
    manager = _PushManager(_TokenReader(_CountingDB()))
    manager.get_user_tokens_bulk = None
    harness = _Harness(manager)

    delivered = harness.deliver_push_notifications(_notifications([11, 12]))

    assert delivered == 2
    assert len(manager.sent) == 2
    assert all(s.get("tokens") is None for s in manager.sent)
    assert manager.scalar_lookups == [], "fan-out itself must not read per user"


def test_send_push_honours_preloaded_tokens_and_scalar_default():
    """DeliveryMixin uses injected tokens; None still triggers one lookup."""
    from src.core.push.manager.delivery import DeliveryMixin

    class _Delivery(DeliveryMixin):
        def __init__(self):
            self._db = SimpleNamespace(execute=lambda *a, **k: None)
            self._notifications = None
            self.lookups = []
            self.sent = []

        def get_user_tokens(self, user_id, platform=None):
            self.lookups.append(user_id)
            return [{"token": "fallback-token", "platform": "android"}]

        def _send_to_platform(self, token_record, *args, **kwargs):
            self.sent.append(token_record["token"])
            return True

        def _get_timestamp(self):
            return 1

        def _token_blind_index(self, token):
            return "idx:" + token

    mgr = _Delivery()
    assert (
        mgr.send_push(
            7, "t", "b", tokens=[{"token": "preloaded", "platform": "android"}]
        )
        == 1
    )
    assert mgr.lookups == []
    assert mgr.sent == ["preloaded"]

    assert mgr.send_push(7, "t", "b") == 1
    assert mgr.lookups == [7]
    assert mgr.sent == ["preloaded", "fallback-token"]
