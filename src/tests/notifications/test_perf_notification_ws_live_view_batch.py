"""PERF: the websocket notification fan-out must batch its live-view gate.

``create_notifications_bulk`` used to call ``_dispatch_notification_event``
once per recipient, and each call re-ran the LIVE ``channels.view`` re-check
— a full owner/member/role/override permission walk — for the single
(server, channel) scope every frame in the fan-out shares. An @everyone ping
therefore paid one ``has_permission`` resolution per recipient at the
delivery boundary, on top of the one batched resolution the creator's
recipient filter already performed.

The bulk dispatcher groups channel-scoped ``NOTIFICATION_CREATE`` frames by
(server, channel) and resolves each group with ONE
``get_channel_view_user_ids`` call (the same set-based resolver and
fail-closed rules as the creator filter). Authorities without the bulk API
keep the exact per-user gate. DM/scope-less and non-CREATE frames keep their
pass-through classification, malformed payloads are dropped, and a raising
bulk resolver withholds its whole group.

Run with: pytest src/tests/notifications/test_perf_notification_ws_live_view_batch.py -q -n 0
"""

from types import SimpleNamespace

import pytest

import src.api.websocket as ws_module
import src.core.notifications.manager.creator as notif_creator
import src.core.notifications.manager.event as notif_event
from src.core.events.types import EventType
from src.core.notifications.models import MentionType

pytestmark = pytest.mark.unit

SERVER = 700
OTHER_SERVER = 701
CHANNEL = 42
OTHER_CHANNEL = 43
AUTHOR = 1


class _BulkServers:
    """Servers fake exposing the batched viewer resolver, counting both APIs."""

    def __init__(self, allowed_by_scope, *, raises_for=()):
        self.allowed_by_scope = {
            scope: set(uids) for scope, uids in allowed_by_scope.items()
        }
        self.raises_for = set(raises_for)
        self.bulk_calls = []
        self.has_permission_calls = []

    def has_permission(self, uid, sid, permission, cid=None):
        self.has_permission_calls.append((uid, sid, permission, cid))
        return uid in self.allowed_by_scope.get((sid, cid), set())

    def get_channel_view_user_ids(self, user_ids, sid, cid):
        self.bulk_calls.append((list(user_ids), sid, cid))
        if cid in self.raises_for:
            raise RuntimeError("bulk permission store unavailable")
        return self.allowed_by_scope.get((sid, cid), set()) & set(user_ids)


class _LegacyServers:
    """Servers fake with only the per-user API (no bulk resolver)."""

    def __init__(self, allowed):
        self.allowed = set(allowed)
        self.has_permission_calls = []

    def has_permission(self, uid, sid, permission, cid=None):
        self.has_permission_calls.append((uid, sid, permission, cid))
        return uid in self.allowed


class _Dispatcher:
    def __init__(self):
        self.dispatched = []

    def on_event(self, event, user_ids):
        self.dispatched.append((event, list(user_ids)))


class _EventHarness(notif_event.EventMixin):
    def __init__(self, servers):
        self._servers = servers


def _frame(uid, *, server=SERVER, channel=CHANNEL):
    return {
        "id": str(1000 + uid) if isinstance(uid, int) else "1000",
        "type": "mention",
        "title": "You were mentioned",
        "content_preview": "preview",
        "read": False,
        "created_at": 1,
        "sender_id": str(AUTHOR),
        "server_id": str(server) if server is not None else None,
        "channel_id": str(channel) if channel is not None else None,
    }


def _dispatch_bulk(monkeypatch, servers, entries):
    recorder = _Dispatcher()
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: recorder)
    harness = _EventHarness(servers)
    harness._dispatch_notification_events_bulk(entries)
    return recorder


def test_bulk_live_view_resolves_once_per_channel_not_per_recipient(monkeypatch):
    users = list(range(100, 120))
    allowed = set(users[::2])
    servers = _BulkServers({(SERVER, CHANNEL): allowed})
    entries = [(uid, EventType.NOTIFICATION_CREATE, _frame(uid)) for uid in users]

    recorder = _dispatch_bulk(monkeypatch, servers, entries)

    # After: one batched resolution for the whole fan-out, zero per-user walks.
    assert len(servers.bulk_calls) == 1, servers.bulk_calls
    bulk_uids, sid, cid = servers.bulk_calls[0]
    assert (sid, cid) == (SERVER, CHANNEL)
    assert bulk_uids == users
    assert servers.has_permission_calls == []
    # Verdicts and dispatch order are unchanged: only allowed, in order.
    assert [uids[0] for _event, uids in recorder.dispatched] == [
        uid for uid in users if uid in allowed
    ]
    assert all(
        event.data["content_preview"] == "preview"
        for event, _uids in recorder.dispatched
    )


def test_bulk_live_view_groups_by_distinct_scope(monkeypatch):
    servers = _BulkServers(
        {
            (SERVER, CHANNEL): {10},
            (SERVER, OTHER_CHANNEL): {11},
            (OTHER_SERVER, CHANNEL): {12},
        }
    )
    entries = [
        (10, EventType.NOTIFICATION_CREATE, _frame(10)),
        (11, EventType.NOTIFICATION_CREATE, _frame(11, channel=OTHER_CHANNEL)),
        (12, EventType.NOTIFICATION_CREATE, _frame(12, server=OTHER_SERVER)),
        (99, EventType.NOTIFICATION_CREATE, _frame(99)),
        (98, EventType.NOTIFICATION_CREATE, _frame(98, channel=OTHER_CHANNEL)),
    ]

    recorder = _dispatch_bulk(monkeypatch, servers, entries)

    assert len(servers.bulk_calls) == 3, servers.bulk_calls
    assert {call[1:] for call in servers.bulk_calls} == {
        (SERVER, CHANNEL),
        (SERVER, OTHER_CHANNEL),
        (OTHER_SERVER, CHANNEL),
    }
    # Each bulk call only ever carries its own scope's recipients.
    for bulk_uids, sid, cid in servers.bulk_calls:
        if (sid, cid) == (SERVER, CHANNEL):
            assert bulk_uids == [10, 99]
        elif (sid, cid) == (SERVER, OTHER_CHANNEL):
            assert bulk_uids == [11, 98]
        else:
            assert bulk_uids == [12]
    assert [uids[0] for _event, uids in recorder.dispatched] == [10, 11, 12]
    assert servers.has_permission_calls == []


def test_bulk_resolver_failure_fails_closed_for_that_group_only(monkeypatch):
    servers = _BulkServers(
        {(SERVER, CHANNEL): {10}, (SERVER, OTHER_CHANNEL): {11}},
        raises_for={CHANNEL},
    )
    entries = [
        (10, EventType.NOTIFICATION_CREATE, _frame(10)),
        (11, EventType.NOTIFICATION_CREATE, _frame(11, channel=OTHER_CHANNEL)),
    ]

    recorder = _dispatch_bulk(monkeypatch, servers, entries)

    # The raising scope withholds its frame; the healthy scope still delivers.
    assert [uids[0] for _event, uids in recorder.dispatched] == [11]


def test_bulk_without_bulk_api_keeps_exact_per_user_gate(monkeypatch):
    servers = _LegacyServers({10, 12})
    entries = [
        (uid, EventType.NOTIFICATION_CREATE, _frame(uid)) for uid in (10, 11, 12)
    ]

    recorder = _dispatch_bulk(monkeypatch, servers, entries)

    assert [uids[0] for _event, uids in recorder.dispatched] == [10, 12]
    assert [call[0] for call in servers.has_permission_calls] == [10, 11, 12]


def test_bulk_pass_through_and_strict_id_rules(monkeypatch):
    servers = _BulkServers({(SERVER, CHANNEL): {1, 10}})
    entries = [
        # DM frame (no channel scope): passes through, no bulk resolution.
        (20, EventType.NOTIFICATION_CREATE, _frame(20, server=None, channel=None)),
        # Non-CREATE frame: pass-through classification unchanged.
        (21, EventType.NOTIFICATION_UPDATE, {"id": "x", "read": True}),
        # Malformed CREATE payload: dropped, never dispatched.
        (22, EventType.NOTIFICATION_CREATE, None),
        # Bool/str recipients must never be int-laundered onto user 1's verdict.
        (True, EventType.NOTIFICATION_CREATE, _frame(1)),
        ("10", EventType.NOTIFICATION_CREATE, _frame(10)),
        (10, EventType.NOTIFICATION_CREATE, _frame(10)),
    ]

    recorder = _dispatch_bulk(monkeypatch, servers, entries)

    dispatched = [uids[0] for _event, uids in recorder.dispatched]
    assert dispatched == [20, 21, 10]
    assert len(servers.bulk_calls) == 1
    # Only the genuine int recipient entered the bulk query.
    assert servers.bulk_calls[0][0] == [10]


class _CreatorHarness(notif_creator.NotificationCreatorMixin, notif_event.EventMixin):
    """Creator + event mixins over a stub DB, for the bulk fan-out loop."""

    def __init__(self, servers):
        self._servers = servers
        self._next_id = 5000
        self.push_batches = []
        self._db = SimpleNamespace(
            begin_transaction=lambda: None,
            commit=lambda: None,
            rollback=lambda: None,
            execute_many=lambda *a, **k: None,
            # Post-insert ownership probe: model every attempted row as
            # persisted so this test keeps asserting the full fan-out.
            fetch_all=lambda sql, params=(): [{"id": i} for i in params],
        )

    def _generate_id(self):
        self._next_id += 1
        return self._next_id

    def _get_timestamp(self):
        return 123

    def _existing_notification_users(self, message_id):
        return set()

    def _bump_unread_counts_bulk(self, *a, **k):
        return None

    def _queue_push_delivery(self, notifications):
        self.push_batches.append(list(notifications))


def test_create_notifications_bulk_dispatches_with_one_live_view_resolution(
    monkeypatch,
):
    users = list(range(200, 212))
    allowed = set(users[::2])
    servers = _BulkServers({(SERVER, CHANNEL): allowed})
    recorder = _Dispatcher()
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: recorder)
    harness = _CreatorHarness(servers)

    results = harness.create_notifications_bulk(
        user_ids=users,
        author_id=AUTHOR,
        message_id=9000,
        conversation_id=99,
        server_id=SERVER,
        channel_id=CHANNEL,
        thread_id=None,
        mention_types={uid: MentionType.USER for uid in users},
        content_preview="hello there",
        created_at=123,
    )

    # Creation itself is unchanged: every recipient gets a row/result.
    assert [n.user_id for n in results] == users
    assert len(harness.push_batches) == 1
    assert [n.user_id for n in harness.push_batches[0]] == users
    # The websocket fan-out paid one batched live-view resolution, not twelve
    # per-recipient permission walks, and only viewers received a frame.
    assert len(servers.bulk_calls) == 1, servers.bulk_calls
    assert servers.bulk_calls[0][0] == users
    assert servers.has_permission_calls == []
    assert [uids[0] for _event, uids in recorder.dispatched] == [
        uid for uid in users if uid in allowed
    ]
