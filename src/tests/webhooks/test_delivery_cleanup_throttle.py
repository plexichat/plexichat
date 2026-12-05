"""Regression: the scheduled delivery worker must not sweep the retry table every cycle.

``WebhookRetryQueue.cleanup_expired`` self-throttles to one full-table sweep per
``CLEANUP_INTERVAL_MS`` (1 hour). The scheduled worker used to construct a brand
new queue on every 30-second cycle, resetting ``_last_cleanup`` to 0 and
defeating the throttle. Every cycle therefore issued the DELETE plus two UPDATE
full scans over ``webhook_retry_queue`` -- 120x more table scans than intended.
The worker now retains one queue instance so the throttle actually bounds work.
"""

from src.core.webhooks import delivery as delivery_module


class _Result:
    rowcount = 0


class _SweepCountingDB:
    """DB seam that counts full-table retry-queue sweep statements."""

    def __init__(self):
        self.sweeps = 0

    def execute(self, sql, params=None):
        normalized = " ".join(sql.split()).upper()
        if "DELETE FROM WEBHOOK_RETRY_QUEUE" in normalized:
            self.sweeps += 1
        return _Result()


def test_delivery_job_sweep_is_throttled_across_cycles(monkeypatch):
    db = _SweepCountingDB()

    def _no_due(*args, **kwargs):
        return {"processed": 0, "delivered": 0, "failed": 0, "transport_errors": 0}

    monkeypatch.setattr(delivery_module, "process_due_retries", _no_due)

    job = delivery_module.WebhookDeliveryJob(
        db, config={"delivery_interval_seconds": 30}
    )
    for _ in range(3):
        job.run_once()

    # Before the fix each cycle created a fresh queue with _last_cleanup = 0,
    # so all three cycles swept the whole table. One retained queue sweeps once.
    assert db.sweeps == 1
