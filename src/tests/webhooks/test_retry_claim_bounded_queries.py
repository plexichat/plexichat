"""Regression: claiming a due webhook batch must issue ONE bounded statement.

The webhook outbox (retry queue) used to SELECT its due rows and then run one
``UPDATE ... SET status='delivering' WHERE id=?`` per row. A fan-out of N
endpoints therefore paid for N claim round-trips. ``get_pending_retries`` now
claims the entire due batch in a single atomic ``UPDATE ... RETURNING``; the
RETURNING rows are exactly those this worker claimed, so the no-double-
delivery guarantee is preserved.
"""

from src.core.webhooks.retry import WebhookRetryQueue


def _is_claim(sql):
    return "SET STATUS = 'DELIVERING'" in " ".join(sql.split()).upper()


class _CountingDB:
    """Proxy that counts claim round-trips without changing any results."""

    def __init__(self, db):
        self._db = db
        self.claim_updates = 0
        self.due_selects = 0

    def __getattr__(self, name):
        return getattr(self._db, name)

    def execute(self, sql, params=None):
        if _is_claim(sql):
            self.claim_updates += 1
        return self._db.execute(sql, params)

    def fetch_all(self, sql, params=None):
        if (
            " ".join(sql.split())
            .upper()
            .startswith("SELECT ID FROM WEBHOOK_RETRY_QUEUE")
        ):
            self.due_selects += 1
        return self._db.fetch_all(sql, params)


class _RacingDB:
    """Claim one row via a competing worker just before our claim statement."""

    def __init__(self, db):
        self._db = db
        self.raced = False

    def __getattr__(self, name):
        return getattr(self._db, name)

    def execute(self, sql, params=None):
        if _is_claim(sql) and not self.raced:
            self.raced = True
            # A competing worker grabs the oldest due row first. Our single
            # claim statement must skip it (status guard + RETURNING).
            self._db.execute(
                "UPDATE webhook_retry_queue SET status = 'delivering' "
                "WHERE id = (SELECT MIN(id) FROM webhook_retry_queue "
                "WHERE status = 'pending')"
            )
        return self._db.execute(sql, params)


def _fanout(queue, count):
    for i in range(count):
        queue.enqueue(
            webhook_id=i + 1,
            event_type="message.created",
            payload={"event": "message.created", "n": i},
            endpoint_url="https://example.com/hook",
        )


def test_fanout_claim_uses_one_bounded_statement(db):
    counting = _CountingDB(db)
    queue = WebhookRetryQueue(counting)
    _fanout(queue, 25)
    counting.claim_updates = 0
    counting.due_selects = 0

    claimed = queue.get_pending_retries(limit=100)

    assert len(claimed) == 25
    assert len({row["id"] for row in claimed}) == 25
    assert all(isinstance(row["payload"], dict) for row in claimed)
    assert all(row["payload_raw_json"] for row in claimed)
    # Before the fix these were 25: one UPDATE per claimed recipient, plus a
    # pre-claim SELECT. Now the whole fan-out is claimed in one statement.
    assert counting.claim_updates == 1
    assert counting.due_selects == 0


def test_claim_statement_count_is_independent_of_batch_size(db):
    for size in (1, 5, 40):
        counting = _CountingDB(db)
        queue = WebhookRetryQueue(counting)
        _fanout(queue, size)
        counting.claim_updates = 0

        claimed = queue.get_pending_retries(limit=100)

        assert len(claimed) == size
        assert counting.claim_updates == 1
        # Every claimed row left 'pending'/'retrying'; none can be re-claimed
        # by a second worker.
        assert WebhookRetryQueue(db).get_pending_retries(limit=100) == []
        db.execute("DELETE FROM webhook_retry_queue")


def test_racing_worker_is_not_double_delivered(db):
    racing = _RacingDB(db)
    queue = WebhookRetryQueue(racing)
    _fanout(queue, 6)

    claimed = queue.get_pending_retries(limit=100)

    # The competitor took the oldest row; our RETURNING set excludes it.
    assert len(claimed) == 5
    assert len({row["id"] for row in claimed}) == 5
    assert all(row["status"] == "delivering" for row in claimed)
    assert racing.raced is True
