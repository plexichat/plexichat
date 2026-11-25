"""Regression: artifact retention must not duplicate the Stash cleanup sweep.

``RetentionCleanupJob`` and the dedicated ``StashCleanupJob`` were both started
by the server initializer, and both called ``cleanup_expired_tickets`` and
``purge_deleted_items`` on every (default 60-minute) tick. That doubled the
full-table scans on the Stash tables for no benefit. The dedicated job is the
canonical owner: it is capability-gated and resolves its manager through
``_resolve_manager()``, which wires the media module so referenced objects are
actually deleted. Keep the retention job from re-introducing the second scan.
"""


def test_retention_job_does_not_duplicate_stash_cleanup(db, monkeypatch):
    from src.core.artifacts import retention
    from src.core.suite import stash as stash_module

    calls = {"windows": 0, "purge": 0, "stash": []}

    def _windows(target_db, config):
        calls["windows"] += 1
        return 0

    def _purge(target_db, config):
        calls["purge"] += 1
        return 0

    class GuardStashManager:
        """Record any attempt to run Stash cleanup from the retention job."""

        def __init__(self, *args, **kwargs):
            calls["stash"].append("init")

        def cleanup_expired_tickets(self):
            calls["stash"].append("tickets")
            return 0

        def purge_deleted_items(self, *args, **kwargs):
            calls["stash"].append("items")
            return 0

    monkeypatch.setattr(retention, "_apply_retention_windows", _windows)
    monkeypatch.setattr(retention, "purge_expired", _purge)
    monkeypatch.setattr(stash_module, "StashManager", GuardStashManager)

    job = retention.RetentionCleanupJob(
        db, {"retention": {"purge_expired": True}}
    )
    result = job.run_once()

    # The core artifact cycle still runs exactly once.
    assert calls["windows"] == 1
    assert calls["purge"] == 1
    # No second Stash sweep: no duplicated full-table scan per tick.
    assert calls["stash"] == []
    assert result == {"applied": 0, "purged": 0}
