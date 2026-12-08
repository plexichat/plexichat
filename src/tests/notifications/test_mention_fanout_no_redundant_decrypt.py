"""PERF: bulk mention fan-out must not decrypt one preview per recipient.

``create_notifications_bulk`` encrypts the content preview once per recipient
for at-rest storage, then used to decrypt every stored blob again while
building the in-memory ``Notification`` list and the websocket event payloads.
The plaintext is already in the caller's ``content_preview`` argument, so an
@everyone fan-out over N users paid N redundant decryption passes on top of
the batched database work. A previous change only hoisted the ``decrypt_data``
import out of that loop; this regression pins the stronger invariant that the
loop performs no decryption at all while preserving the dispatched preview.

The test forces the encrypted-preview branch with a deterministic stub so it
does not depend on the encryption layer being initialized in a given test
environment. Before the fix the decrypt spy is called once per recipient and
the dispatched preview comes from the spy; after it, neither happens.
"""

import pytest

from src.core.notifications.manager import creator as creator_module
from src.core.notifications.manager.creator import NotificationCreatorMixin

pytestmark = [pytest.mark.unit, pytest.mark.notifications, pytest.mark.messaging]

N_RECIPIENTS = 8
PREVIEW = "hello @everyone - fanout preview contents"


class _FakeDB:
    def begin_transaction(self):
        pass

    def execute_many(self, sql, params, **kwargs):
        pass

    def fetch_all(self, sql, params):
        # Post-insert ownership probe: model every attempted row as persisted.
        return [{"id": notif_id} for notif_id in params]

    def commit(self):
        pass

    def rollback(self):
        pass


class _FakeCreator:
    """Duck-typed stand-in exposing only what create_notifications_bulk uses."""

    def __init__(self):
        self._db = _FakeDB()
        self._next_id = 0
        self.dispatched = []

    def _existing_notification_users(self, message_id):
        return set()

    def _generate_id(self):
        self._next_id += 1
        return 1_000_000 + self._next_id

    def _bump_unread_counts_bulk(self, *args, **kwargs):
        pass

    def _dispatch_notification_event(self, *args, **kwargs):
        self.dispatched.append(args)

    def _build_notification_title(self, *args, **kwargs):
        return "title"

    def _build_notification_link(self, *args, **kwargs):
        return "link"

    def _queue_push_delivery(self, results):
        pass


def _bulk(creator, user_ids):
    return NotificationCreatorMixin.create_notifications_bulk(
        creator,
        user_ids=user_ids,
        author_id=7,
        message_id=555_000,
        conversation_id=999_000,
        server_id=100_000,
        channel_id=200_000,
        thread_id=None,
        mention_types={},
        content_preview=PREVIEW,
        created_at=1_700_000_000_000,
    )


def test_bulk_fanout_does_not_decrypt_per_recipient(monkeypatch):
    user_ids = [10_000 + i for i in range(N_RECIPIENTS)]

    decrypt_calls = []

    def _spy_decrypt(ciphertext, *, context):
        decrypt_calls.append(context)
        return "DECRYPTED-BY-SPY"

    # ``raising=False`` keeps this test valid before and after the fix: the
    # bound name may disappear entirely once the redundant call is removed.
    monkeypatch.setattr(creator_module, "decrypt_data", _spy_decrypt, raising=False)
    # Force the "stored encrypted preview" branch without depending on the
    # real crypto layer being initialized for this environment.
    monkeypatch.setattr(
        creator_module,
        "_encrypt_content_preview",
        lambda preview, notif_id: f"ENC:{notif_id}",
    )

    creator = _FakeCreator()
    results = _bulk(creator, user_ids)

    # Before: one decrypt per recipient. After: zero, independent of N.
    assert decrypt_calls == []
    assert len(results) == N_RECIPIENTS
    # The caller's preview is what reaches both the result list and the event.
    assert all(n.content_preview == PREVIEW for n in results)
    assert all(call[2]["content"] == PREVIEW for call in creator.dispatched)
