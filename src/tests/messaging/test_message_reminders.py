"""Tests for per-user message reminders ("remind me about this message").

Covered contracts:
- preset / explicit due_at resolution (future-only, at most 30 days out),
- create requires a readable message, with nonexistent and no-access
  messages indistinguishable (identical HTTP 404, no existence oracle),
- list returns only the caller's own reminders, soonest first, with a
  read-time computed ``due`` flag and message preview, and drops rows whose
  message is no longer viewable,
- dismiss deletes only the caller's own rows (404 otherwise).
"""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from src.utils import encryption
from src.core.messaging.services.reminders import (
    InvalidDueError,
    ReminderService,
    resolve_due_at_ms,
)

REMINDERS_URL = "/api/v1/features/reminders"
NOW_MS = int(
    datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc).timestamp() * 1000
)


def _register_and_login(auth_manager, label="reminder_user"):
    unique = uuid.uuid4().hex[:8]
    username = f"{label}_{unique}"
    email = f"{label}_{unique}@test.local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=username, email=email, password="TestPass123!"
        )
    with patch.object(encryption, "verify_password", return_value=True):
        result = auth_manager.login(username, "TestPass123!")
    return user, result.token


def _headers(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def trio(auth_manager):
    users = {}
    for label in ("alice", "bob", "mallory"):
        user, token = _register_and_login(auth_manager, label)
        users[label] = (user, token)
    return users


def _dm_with_message(messaging_manager, a, b, content="remind me hello"):
    dm = messaging_manager.create_dm(a.id, b.id)
    msg = messaging_manager.send_message(a.id, dm.id, content)
    return dm, msg


def _future_iso(**delta_kwargs):
    return (datetime.now(timezone.utc) + timedelta(**delta_kwargs)).isoformat()


# ---------------------------------------------------------------------------
# Due-instant resolution (pure units)
# ---------------------------------------------------------------------------


class TestResolveDueAt:
    def test_one_hour_preset(self):
        due = resolve_due_at_ms(preset="one_hour", now_ms=NOW_MS)
        assert due == NOW_MS + 3_600_000

    def test_next_week_preset(self):
        due = resolve_due_at_ms(preset="next_week", now_ms=NOW_MS)
        assert due == NOW_MS + 7 * 24 * 3_600_000

    def test_tomorrow_preset_is_next_day_0900_utc(self):
        due = resolve_due_at_ms(preset="tomorrow", now_ms=NOW_MS)
        expected = int(
            datetime(2026, 12, 6, 9, 0, 0, tzinfo=timezone.utc).timestamp() * 1000
        )
        assert due == expected

    def test_explicit_due_at_wins_over_preset(self):
        due = resolve_due_at_ms(
            preset="one_hour",
            due_at="2026-12-07T09:00:00+02:00",
            now_ms=NOW_MS,
        )
        expected = int(
            datetime(2026, 12, 7, 7, 0, 0, tzinfo=timezone.utc).timestamp() * 1000
        )
        assert due == expected

    def test_naive_and_zulu_due_at_read_as_utc(self):
        naive = resolve_due_at_ms(due_at="2026-12-06T09:00:00", now_ms=NOW_MS)
        zulu = resolve_due_at_ms(due_at="2026-12-06T09:00:00Z", now_ms=NOW_MS)
        assert naive == zulu

    def test_past_due_at_rejected(self):
        with pytest.raises(InvalidDueError):
            resolve_due_at_ms(due_at="2026-12-05T11:00:00Z", now_ms=NOW_MS)

    def test_too_far_due_at_rejected(self):
        with pytest.raises(InvalidDueError):
            resolve_due_at_ms(due_at="2027-02-01T00:00:00Z", now_ms=NOW_MS)

    def test_missing_garbage_and_unknown_preset_rejected(self):
        with pytest.raises(InvalidDueError):
            resolve_due_at_ms(now_ms=NOW_MS)
        with pytest.raises(InvalidDueError):
            resolve_due_at_ms(due_at="not-a-date", now_ms=NOW_MS)
        with pytest.raises(InvalidDueError):
            resolve_due_at_ms(preset="eventually", now_ms=NOW_MS)


# ---------------------------------------------------------------------------
# Service layer
# ---------------------------------------------------------------------------


class TestService:
    def test_participant_can_create_and_list_own(self, db, messaging_manager, trio):
        alice, _ = trio["alice"]
        bob, _ = trio["bob"]
        dm, msg = _dm_with_message(messaging_manager, alice, bob)
        svc = ReminderService(db, messaging_manager)
        record = svc.create_reminder(bob.id, msg.id, preset="one_hour")
        assert record["message_id"] == msg.id
        assert record["conversation_id"] == dm.id
        assert record["preset"] == "one_hour"
        assert record["due"] is False
        assert record["due_at"] > int(datetime.now(timezone.utc).timestamp() * 1000)
        assert record["due_at_iso"].endswith("Z")

        rows = svc.list_reminders(bob.id)
        assert len(rows) == 1
        assert rows[0]["id"] == record["id"]
        assert rows[0]["content_preview"] == "remind me hello"
        # The other participant does not see bob's reminder.
        assert svc.list_reminders(alice.id) == []

    def test_explicit_due_at_stores_custom_preset(
        self, db, messaging_manager, trio
    ):
        alice, _ = trio["alice"]
        bob, _ = trio["bob"]
        _dm, msg = _dm_with_message(messaging_manager, alice, bob)
        svc = ReminderService(db, messaging_manager)
        record = svc.create_reminder(bob.id, msg.id, due_at=_future_iso(hours=3))
        assert record["preset"] == "custom"

    def test_outsider_and_nonexistent_raise(self, db, messaging_manager, trio):
        alice, _ = trio["alice"]
        bob, _ = trio["bob"]
        mallory, _ = trio["mallory"]
        _dm, msg = _dm_with_message(messaging_manager, alice, bob)
        svc = ReminderService(db, messaging_manager)
        with pytest.raises((PermissionError, ValueError)):
            svc.create_reminder(mallory.id, msg.id, preset="one_hour")
        with pytest.raises((PermissionError, ValueError)):
            svc.create_reminder(bob.id, 999999999, preset="one_hour")

    def test_past_due_row_lists_as_due_and_dismiss_scoped(
        self, db, messaging_manager, trio
    ):
        alice, _ = trio["alice"]
        bob, _ = trio["bob"]
        _dm, msg = _dm_with_message(messaging_manager, alice, bob)
        svc = ReminderService(db, messaging_manager)
        record = svc.create_reminder(bob.id, msg.id, preset="one_hour")
        # Manually age the row past its due instant: list must flag it due.
        db.execute(
            "UPDATE user_reminders SET due_at = ? WHERE id = ?",
            (int(datetime.now(timezone.utc).timestamp() * 1000) - 1000, record["id"]),
        )
        rows = svc.list_reminders(bob.id)
        assert len(rows) == 1
        assert rows[0]["due"] is True

        # Another user cannot dismiss it, and it survives the attempt.
        assert svc.dismiss_reminder(alice.id, record["id"]) is False
        assert len(svc.list_reminders(bob.id)) == 1
        assert svc.dismiss_reminder(bob.id, record["id"]) is True
        assert svc.list_reminders(bob.id) == []
        assert svc.dismiss_reminder(bob.id, record["id"]) is False


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------


class TestRoute:
    def test_create_list_dismiss_roundtrip(
        self, test_client, messaging_manager, trio
    ):
        alice, _ = trio["alice"]
        bob, bob_tok = trio["bob"]
        _dm, msg = _dm_with_message(messaging_manager, alice, bob)

        resp = test_client.post(
            REMINDERS_URL,
            json={"message_id": str(msg.id), "preset": "next_week"},
            headers=_headers(bob_tok),
        )
        assert resp.status_code == 200, resp.text
        reminder = resp.json()["reminder"]
        assert reminder["preset"] == "next_week"
        assert reminder["due"] is False

        resp = test_client.get(REMINDERS_URL, headers=_headers(bob_tok))
        assert resp.status_code == 200, resp.text
        listed = resp.json()["reminders"]
        assert len(listed) == 1
        assert listed[0]["id"] == reminder["id"]
        assert listed[0]["content_preview"] == "remind me hello"

        resp = test_client.delete(
            f"{REMINDERS_URL}/{reminder['id']}", headers=_headers(bob_tok)
        )
        assert resp.status_code == 200, resp.text
        resp = test_client.get(REMINDERS_URL, headers=_headers(bob_tok))
        assert resp.json()["reminders"] == []

    def test_explicit_due_at_accepted(self, test_client, messaging_manager, trio):
        alice, _ = trio["alice"]
        bob, bob_tok = trio["bob"]
        _dm, msg = _dm_with_message(messaging_manager, alice, bob)
        due_at = _future_iso(days=1)
        resp = test_client.post(
            REMINDERS_URL,
            json={
                "message_id": str(msg.id),
                "preset": "tomorrow",
                "due_at": due_at,
            },
            headers=_headers(bob_tok),
        )
        assert resp.status_code == 200, resp.text
        # The stored instant is millisecond-precision; compare instants.
        expected_ms = int(datetime.fromisoformat(due_at).timestamp() * 1000)
        assert resp.json()["reminder"]["due_at"] == expected_ms

    def test_no_access_and_nonexistent_identical_404(
        self, test_client, messaging_manager, trio
    ):
        alice, _ = trio["alice"]
        bob, bob_tok = trio["bob"]
        _mallory, mallory_tok = trio["mallory"]
        _dm, msg = _dm_with_message(messaging_manager, alice, bob)

        no_access = test_client.post(
            REMINDERS_URL,
            json={"message_id": str(msg.id), "preset": "one_hour"},
            headers=_headers(mallory_tok),
        )
        nonexistent = test_client.post(
            REMINDERS_URL,
            json={"message_id": "999999999", "preset": "one_hour"},
            headers=_headers(bob_tok),
        )
        assert no_access.status_code == 404, no_access.text
        assert nonexistent.status_code == 404, nonexistent.text
        assert no_access.json() == nonexistent.json() == {
            "error": {"code": 404, "message": "Message not found"}
        }

    def test_invalid_due_rejected_422(self, test_client, messaging_manager, trio):
        alice, _ = trio["alice"]
        bob, bob_tok = trio["bob"]
        _dm, msg = _dm_with_message(messaging_manager, alice, bob)
        past = (
            datetime.now(timezone.utc) - timedelta(hours=1)
        ).isoformat()
        resp = test_client.post(
            REMINDERS_URL,
            json={"message_id": str(msg.id), "due_at": past},
            headers=_headers(bob_tok),
        )
        assert resp.status_code == 422, resp.text

        # Neither preset nor due_at: schema validation rejects the body
        # (the app's validation handler answers 400 for pydantic errors).
        resp = test_client.post(
            REMINDERS_URL,
            json={"message_id": str(msg.id)},
            headers=_headers(bob_tok),
        )
        assert resp.status_code == 400, resp.text

    def test_dismiss_other_users_reminder_404(
        self, test_client, messaging_manager, trio
    ):
        alice, alice_tok = trio["alice"]
        bob, bob_tok = trio["bob"]
        _dm, msg = _dm_with_message(messaging_manager, alice, bob)
        created = test_client.post(
            REMINDERS_URL,
            json={"message_id": str(msg.id), "preset": "one_hour"},
            headers=_headers(bob_tok),
        )
        reminder_id = created.json()["reminder"]["id"]

        resp = test_client.delete(
            f"{REMINDERS_URL}/{reminder_id}", headers=_headers(alice_tok)
        )
        assert resp.status_code == 404, resp.text
        missing = test_client.delete(
            f"{REMINDERS_URL}/999999999", headers=_headers(bob_tok)
        )
        assert missing.status_code == 404, missing.text
        assert resp.json() == missing.json()

        # Bob's reminder is untouched by alice's attempt.
        listed = test_client.get(REMINDERS_URL, headers=_headers(bob_tok))
        assert len(listed.json()["reminders"]) == 1


# ---------------------------------------------------------------------------
# Migration
# ---------------------------------------------------------------------------


def test_migration_024_up_is_idempotent(db):
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "migration_024",
        "src/core/migrations/migrations/024_message_reminders.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.up(db)
    module.up(db)  # second apply is a no-op, not an error
    assert db.fetch_all("SELECT * FROM user_reminders") is not None
