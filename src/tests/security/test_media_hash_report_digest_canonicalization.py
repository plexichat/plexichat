"""Regression: the hash-report writer must canonicalize digests like enforcement.

``DeduplicationManager.compute_hash()`` produces lowercase hex digests and
``BlockingMixin.is_blocked()`` compares them with an exact ``hash_value = ?``
lookup. The admin manual-block route also folds with ``strip().lower()``.
``ReportingMixin.report_hash()``, the writer behind ``POST /media/hash-reports``,
stored the submitted value verbatim. ``media_blocked_hashes.hash_value`` is a
case-/whitespace-sensitive PRIMARY KEY and the reporter dedup / auto-block count
queries are exact, so case/whitespace variants fork additional addressable rows:
the pending-report count is split so the auto-block threshold never fires, and a
block row written from one spelling can never match the lowercase digest that
enforcement computes.

Non-vacuous: the second test drives auto-block with two spellings of ONE digest
and asserts a single canonical block row that enforcement can actually see.
"""

from types import SimpleNamespace

from src.core.media.deduplication import DeduplicationManager


LOWER = "a" * 64
UPPER = "A" * 64


class _DedupDB:
    """DB double: exact-match count/report/blocked-hash-primary-key semantics."""

    def __init__(self):
        self.reports = []
        self.blocked = []
        self.count_keys = []
        self.lookup_keys = []

    def fetch_one(self, sql, params=()):
        norm = " ".join(str(sql).split()).lower()
        if "count(*) as count from media_hash_reports" in norm:
            self.count_keys.append(tuple(params))
            n = sum(
                1
                for h, status in self.reports
                if h == params[0] and status == "pending"
            )
            return {"count": n}
        if "select reason from media_blocked_hashes" in norm:
            self.lookup_keys.append(tuple(params))
            for value, hash_type, reason in self.blocked:
                if value == params[0] and hash_type == "sha256":
                    return {"reason": reason}
            return None
        return None

    def execute(self, sql, params=()):
        norm = " ".join(str(sql).split()).lower()
        if norm.startswith("insert into media_hash_reports"):
            # (id, hash_value, phash_value, reporter_id, ...): params[1] is the hash.
            self.reports.append((params[1], "pending"))
        return SimpleNamespace(rowcount=1)

    def upsert(self, table, columns, values, conflict_columns=None):
        if table == "media_blocked_hashes":
            key = (values[0], values[1])
            for index, existing in enumerate(self.blocked):
                if (existing[0], existing[1]) == key:
                    self.blocked[index] = (values[0], values[1], values[3])
                    return True
            self.blocked.append((values[0], values[1], values[3]))
        return True


def _manager(db, threshold):
    manager = DeduplicationManager(db)
    manager._config["auto_block_threshold"] = threshold
    return manager


def test_report_hash_is_stored_in_canonical_lowercase_form():
    db = _DedupDB()
    manager = _manager(db, threshold=99)
    manager.report_hash("  " + UPPER + "  ", reporter_id=1, reason="spam")

    assert db.reports == [(LOWER, "pending")]
    assert db.count_keys == [(LOWER,)]


def test_case_variants_cannot_fork_a_second_blocklist_row():
    db = _DedupDB()
    manager = _manager(db, threshold=2)
    manager.report_hash(UPPER, reporter_id=1, reason="spam")
    manager.report_hash(" " + LOWER + " ", reporter_id=2, reason="spam")

    # One canonical digest across both spellings: a single block row that the
    # lowercase computed digest can actually match.
    assert db.blocked == [(LOWER, "sha256", "Auto-blocked: 2 reports")]
    assert manager.is_blocked(LOWER) == (True, "Auto-blocked: 2 reports")
