"""Regression: queued deliveries must not re-read the webhook row per event.

``WebhookDeliveryJob`` drains a batch of due retry rows with
``require_live_owner=True``. Each row used to trigger its own
``SELECT ... FROM webhook_webhooks WHERE id = ?`` before the live
owner/channel/server/member checks, so a batch of N events paid for N reads of
the same authoritative table. The batch now resolves every webhook row in one
``WHERE id IN (...)`` query while still reading live state at execution time;
no signing key or rotation state is cached.
"""

from src.core.webhooks.delivery import process_due_retries


class _StubDB:
    """Counts webhook-row reads; answers the surrounding live checks."""

    def __init__(self, webhook_rows):
        self.webhook_rows = webhook_rows
        self.webhook_row_lookups = 0

    def fetch_all(self, sql, params=None):
        if "FROM webhook_webhooks" in sql and "creator_id" in sql:
            self.webhook_row_lookups += 1
            ids = [int(i) for i in (params or ())]
            return [dict(self.webhook_rows[i]) for i in ids if i in self.webhook_rows]
        raise AssertionError("unexpected fetch_all: %s" % sql)

    def fetch_one(self, sql, params=None):
        if "FROM webhook_webhooks" in sql and "creator_id" in sql:
            self.webhook_row_lookups += 1
            row = self.webhook_rows.get(int(params[0]))
            return dict(row) if row else None
        if "FROM srv_channels" in sql:
            return {"deleted": 0}
        if "FROM srv_servers" in sql:
            return {"deleted": 0}
        if "FROM auth_users" in sql:
            return {"account_locked": 0, "deletion_status": "active"}
        if "FROM srv_members" in sql:
            return {"id": 1} if "user_id" in sql else {"present": 1}
        raise AssertionError("unexpected fetch_one: %s" % sql)


class _StubQueue:
    def __init__(self, db, records):
        self._db = db
        self._records = records
        self.succeeded = []

    def get_pending_retries(self, limit=100):
        return list(self._records)

    def mark_success(self, retry_id, status):
        self.succeeded.append(retry_id)

    def mark_failure_with_counts(self, record, status, error):
        raise AssertionError("unexpected failed delivery")


class _CapturingDeliverer:
    def __init__(self):
        self.payloads = []

    def deliver(self, record):
        self.payloads.append(record["payload"])
        return 200


def _rows_and_records():
    rows = {
        10: {"id": 10, "creator_id": 1, "channel_id": 100, "server_id": 1000},
        11: {"id": 11, "creator_id": 1, "channel_id": 100, "server_id": 1000},
        12: {"id": 12, "creator_id": 1, "channel_id": 100, "server_id": 1000},
    }
    records = [
        {
            "id": i,
            "webhook_id": wid,
            "payload": {"n": i},
            "endpoint_url": "https://example.com/hook",
        }
        for i, wid in enumerate([10, 11, 99, 12])
    ]
    return rows, records


def test_batch_resolves_webhook_rows_once_and_delivers_survivors():
    rows, records = _rows_and_records()
    db = _StubDB(rows)
    queue = _StubQueue(db, records)
    deliverer = _CapturingDeliverer()

    stats = process_due_retries(queue, deliverer, require_live_owner=True)

    # Before the fix this was 4: one SELECT per queued delivery.
    assert db.webhook_row_lookups == 1
    assert stats["processed"] == 3
    assert stats["delivered"] == 3
    assert stats["failed"] == 0
    assert deliverer.payloads == [{"n": 0}, {"n": 1}, {"n": 3}]
    assert queue.succeeded == [0, 1, 3]


def test_batch_failure_falls_back_without_changing_deliveries():
    class _FailingBatchDB(_StubDB):
        def fetch_all(self, sql, params=None):
            if "FROM webhook_webhooks" in sql:
                raise RuntimeError("legacy seam has no IN support")
            return super().fetch_all(sql, params)

    rows, records = _rows_and_records()
    db = _FailingBatchDB(rows)
    queue = _StubQueue(db, records)
    deliverer = _CapturingDeliverer()

    stats = process_due_retries(queue, deliverer, require_live_owner=True)

    assert db.webhook_row_lookups == 4
    assert stats["delivered"] == 3
    assert deliverer.payloads == [{"n": 0}, {"n": 1}, {"n": 3}]
