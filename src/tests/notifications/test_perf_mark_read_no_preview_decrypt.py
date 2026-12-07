"""PERF: read-tracking mutations must not decrypt the notification preview.

``mark_notification_read`` and ``delete_notification`` used to load the whole
notification through ``get_notification`` before writing. That helper selects
every column and runs ``row_to_notification``, which sanitizes and DECRYPTS the
stored content preview -- a keyring lookup plus an AES-GCM open -- even though
the mutation only consumes ``conversation_id`` (to decrement the matching
``notif_unread`` counters) and the row's existence. Acknowledge/dismiss is a
per-notification hot path, so that crypto was pure repeated work.

The tests below pin the replacement: the owner-scoped lookup projects only
``conversation_id``, no decrypt happens on mark-read (first or repeated) or
delete, and the ownership/not-found/counter semantics are unchanged.
"""

import pytest

pytestmark = [pytest.mark.notifications, pytest.mark.unit]


class _QuerySpy:
    """Delegate to the real DB while recording every statement."""

    def __init__(self, real):
        self._real = real
        self.fetch_one_calls = []
        self.execute_calls = []

    def __getattr__(self, name):
        return getattr(self._real, name)

    def fetch_one(self, query, params=None):
        self.fetch_one_calls.append(" ".join(query.split()))
        return self._real.fetch_one(query, params)

    def execute(self, query, params=None, **kwargs):
        self.execute_calls.append(" ".join(query.split()))
        return self._real.execute(query, params, **kwargs)


def _make_notification(
    notification_manager, messaging_manager, author, recipient, body
):
    dm = messaging_manager.create_dm(author.id, recipient.id)
    message = messaging_manager.send_message(
        author.id, dm.id, f"<@{recipient.id}> {body}"
    )
    created = notification_manager.create_notifications_for_message(
        message_id=message.id,
        author_id=author.id,
        conversation_id=dm.id,
        content=message.content,
    )
    assert created, "mention should have produced a notification"
    return created[0]


@pytest.fixture
def decrypt_spy(monkeypatch):
    from src.utils import encryption as enc

    calls = []
    real_decrypt = enc.decrypt_data

    def spy(data, key=None, context=None):
        calls.append(context)
        return real_decrypt(data, key=key, context=context)

    monkeypatch.setattr(enc, "decrypt_data", spy)
    return calls


def _with_spy(manager, call):
    real = manager._db
    spy = _QuerySpy(real)
    manager._db = spy
    try:
        result = call()
    finally:
        manager._db = real
    return result, spy


def test_mark_read_and_delete_never_decrypt_the_preview(
    notification_manager, messaging_manager, three_users, decrypt_spy
):
    author, recipient, _attacker = three_users
    notification = _make_notification(
        notification_manager, messaging_manager, author, recipient, "no decrypt please"
    )

    stored = notification_manager._db.fetch_one(
        "SELECT content_preview_encrypted FROM notif_notifications WHERE id = ?",
        (notification.id,),
    )
    assert stored["content_preview_encrypted"], (
        "test needs an encrypted preview to prove the mutation skips its decrypt"
    )

    before = notification_manager.get_unread_totals(recipient.id)
    assert (before.unread_count, before.mention_count) == (1, 1)

    marked, spy = _with_spy(
        notification_manager,
        lambda: notification_manager.mark_notification_read(
            recipient.id, notification.id
        ),
    )
    assert marked is True
    assert decrypt_spy == [], decrypt_spy

    # The mutation lookup projects only the consumed column, owner-scoped.
    scoped_reads = [q for q in spy.fetch_one_calls if "notif_notifications" in q]
    assert len(scoped_reads) == 1, spy.fetch_one_calls
    assert "conversation_id" in scoped_reads[0]
    assert "content_preview" not in scoped_reads[0]
    assert "SELECT *" not in scoped_reads[0]
    assert "user_id = ?" in scoped_reads[0]

    after = notification_manager.get_unread_totals(recipient.id)
    assert (after.unread_count, after.mention_count) == (0, 0)

    # Idempotent repeat: the already-read path must stay decrypt-free too.
    repeated, _ = _with_spy(
        notification_manager,
        lambda: notification_manager.mark_notification_read(
            recipient.id, notification.id
        ),
    )
    assert repeated is True
    assert decrypt_spy == [], decrypt_spy

    # Delete: same minimal lookup, no preview crypto.
    deleted, _ = _with_spy(
        notification_manager,
        lambda: notification_manager.delete_notification(recipient.id, notification.id),
    )
    assert deleted is True
    assert decrypt_spy == [], decrypt_spy


def test_cross_user_mutation_stays_scoped_and_decrypt_free(
    notification_manager, messaging_manager, three_users, decrypt_spy
):
    from src.core.notifications.exceptions import NotificationNotFoundError

    author, recipient, attacker = three_users
    notification = _make_notification(
        notification_manager, messaging_manager, author, recipient, "keep private"
    )

    for mutation in (
        lambda: notification_manager.mark_notification_read(
            attacker.id, notification.id
        ),
        lambda: notification_manager.delete_notification(attacker.id, notification.id),
    ):
        with pytest.raises(NotificationNotFoundError):
            _with_spy(notification_manager, mutation)
        assert decrypt_spy == [], decrypt_spy

    row = notification_manager._db.fetch_one(
        "SELECT read FROM notif_notifications WHERE id = ?", (notification.id,)
    )
    assert row is not None and not row["read"]

    after = notification_manager.get_unread_totals(recipient.id)
    assert (after.unread_count, after.mention_count) == (1, 1)
