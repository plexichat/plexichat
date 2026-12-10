"""PERF: mention-notification fan-out must not import decrypt_data per recipient.

``create_notifications_bulk`` builds one row per recipient, then hydrates the
result list with one ``Notification(...)`` per row. When previews are stored
encrypted (the production default), that hydration loop executed::

    from src.utils.encryption import decrypt_data

for *every* recipient. A single role/everyone mention in a large server fans
out to thousands of users, so a 1,000-recipient mention paid 1,000 import
dispatches on top of the already-batched DB work. The mixin already binds
``encrypt_data`` from the very same module at import time; binding
``decrypt_data`` alongside it adds no new circular-import surface and leaves
decryption behavior byte-for-byte identical.

This test patches ``builtins.__import__`` (the exact hook ``IMPORT_NAME``
calls) and counts dispatches -- the deterministic technique used by the
sibling import-hotspot tests. It fails before the fix (one dispatch per
encrypted recipient) and passes after (zero), while pinning output parity.
"""

import builtins

import pytest

from src.core.notifications.manager.creator import NotificationCreatorMixin
from src.utils.encryption import encrypt_data

pytestmark = [pytest.mark.unit, pytest.mark.notifications, pytest.mark.messaging]

N_RECIPIENTS = 8
PREVIEW = "hello @everyone - encrypted preview contents"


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


def _count_decrypt_data_imports(user_ids):
    # Warm up so first-time model/enum construction is not attributed to the
    # per-recipient hydration path we measure.
    _bulk(_FakeCreator(), [1])

    real_import = builtins.__import__
    counter = {"n": 0}

    def counting_import(name, globals=None, locals=None, fromlist=(), level=0):
        # Count only the exact statement being hoisted:
        #   from src.utils.encryption import decrypt_data
        # Decryption internals lazily import fcntl per call; that is unrelated
        # to this per-recipient import statement and is deliberately excluded.
        if name == "src.utils.encryption" and "decrypt_data" in (fromlist or ()):
            counter["n"] += 1
        return real_import(name, globals, locals, fromlist, level)

    builtins.__import__ = counting_import
    try:
        _bulk(_FakeCreator(), user_ids)
    finally:
        builtins.__import__ = real_import
    return counter["n"]


def test_mention_fanout_runs_no_imports_per_recipient(db):
    user_ids = [10_000 + i for i in range(N_RECIPIENTS)]
    # Before the fix: N_RECIPIENTS imports (one decrypt_data import per
    # encrypted recipient). After: zero, independent of fan-out size.
    assert _count_decrypt_data_imports(user_ids) == 0


def test_mention_fanout_output_parity(db):
    user_ids = [10_000 + i for i in range(N_RECIPIENTS)]
    # Guard: encryption must actually be active, otherwise data[10] is empty
    # and the loop under test never runs.
    assert encrypt_data(PREVIEW, context="probe") != PREVIEW
    results = _bulk(_FakeCreator(), user_ids)
    assert len(results) == N_RECIPIENTS
    for i, notif in enumerate(results):
        assert int(notif.user_id) == user_ids[i]
        assert notif.content_preview == PREVIEW
