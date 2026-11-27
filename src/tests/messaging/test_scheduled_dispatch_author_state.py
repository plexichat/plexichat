"""Scheduled dispatch must re-check the author's LIVE account state.

A scheduled message is a deferred action: the authority present when it was
queued is captured, not live. The dispatcher re-checks channel membership,
view/send permission and timeout at execution time, but an account-level state
transition -- admin suspension/lock (``account_locked = 1``) or a deletion
freeze (``deletion_status`` frozen/purged) -- retires the author's right to act
on every worker and is NOT reflected in server membership or channel
permissions. Without a live account-state check at dispatch, a message queued
by an author who is later suspended/deleted is still posted by the worker.

HTTP writes enforce account state via ``get_current_user``; the dispatch worker
bypasses HTTP authentication entirely, so it must re-read the authoritative DB
itself. These tests drive ``ScheduledMessageService.dispatch_due_messages`` and
pin fail-closed behaviour: a suspended/frozen author (or an unreadable account
state) must never reach ``send_message``.

Run with: pytest src/tests/messaging/test_scheduled_dispatch_author_state.py -q -n 0
"""

import time
from types import SimpleNamespace

import pytest

import src.api as api
from src.core.messaging.services.scheduled import ScheduledMessageService

USER_ID = 7
CONVERSATION_ID = 4242
CHANNEL_ID = 100
SERVER_ID = 200
SCHEDULED_ID = 999


def _due_row():
    return {
        "id": SCHEDULED_ID,
        "conversation_id": CONVERSATION_ID,
        "author_id": USER_ID,
        "content": "queued before the author was suspended",
        "scheduled_at": int(time.time() * 1000) - 1000,
        "status": "pending",
        "message_id": None,
        "created_at": 1,
        "updated_at": 1,
        "attachments": None,
    }


class _DB:
    """Due row + backing channel + controllable auth_users owner row."""

    def __init__(self, owner):
        # owner: a mapping row, None (no account row), or an Exception to raise.
        self.owner = owner
        self.executed = []

    def fetch_all(self, query, params=()):
        if "FROM msg_scheduled" in query and "status = 'pending'" in query:
            return [_due_row()]
        return []

    def fetch_one(self, query, params=()):
        if "FROM srv_channels" in query:
            return (CHANNEL_ID, SERVER_ID)
        if "FROM auth_users" in query:
            if isinstance(self.owner, Exception):
                raise self.owner
            return self.owner
        return None

    def execute(self, query, params=(), auto_commit=True):
        self.executed.append((query, params))

        class _Cursor:
            rowcount = 1

            def close(self):
                pass

        return _Cursor()


class _Messaging:
    def __init__(self):
        self.sent = []

    def send_message(self, **kwargs):
        self.sent.append(kwargs)
        return SimpleNamespace(id=12345)


def _servers():
    return SimpleNamespace(
        get_channel=lambda channel_id, user_id: object(),
        is_timed_out=lambda user_id, server_id: False,
        get_permissions=lambda user_id, server_id, channel_id: {"messages.send": True},
    )


def _dispatch(monkeypatch, owner):
    monkeypatch.setattr(api, "get_servers", _servers)
    db = _DB(owner)
    messaging = _Messaging()
    service = ScheduledMessageService(db)
    results = service.dispatch_due_messages(messaging)
    return db, messaging, results


@pytest.mark.messaging
class TestScheduledDispatchAuthorState:
    def test_suspended_author_is_not_dispatched(self, monkeypatch):
        """account_locked=1 after scheduling must stop the queued post."""
        _, messaging, results = _dispatch(
            monkeypatch, {"account_locked": 1, "deletion_status": "active"}
        )
        assert messaging.sent == [], "suspended author's queued message was posted"
        assert len(results) == 1
        assert results[0]["status"] == "failed"

    def test_deletion_frozen_author_is_not_dispatched(self, monkeypatch):
        _, messaging, results = _dispatch(
            monkeypatch, {"account_locked": 0, "deletion_status": "frozen"}
        )
        assert messaging.sent == []
        assert results[0]["status"] == "failed"

    def test_account_state_lookup_error_fails_closed(self, monkeypatch):
        _, messaging, results = _dispatch(monkeypatch, RuntimeError("auth read failed"))
        assert messaging.sent == []
        assert results[0]["status"] == "failed"

    def test_active_author_still_dispatches(self, monkeypatch):
        """Control: the new gate must not blanket-deny valid sends."""
        _, messaging, results = _dispatch(
            monkeypatch, {"account_locked": 0, "deletion_status": "active"}
        )
        assert len(messaging.sent) == 1
        assert messaging.sent[0]["user_id"] == USER_ID
        assert results[0]["status"] == "dispatched"
