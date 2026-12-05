"""Concurrent duplicate legacy reports must collapse to one pending row.

The legacy report routes (``src/api/routes/reports.py``) de-duplicate with a
check-then-insert: ``find_open_message_report`` /
``find_open_user_report`` and, only when nothing is pending, an insert. Two
workers handling the same double-submitted request can both pass that check
before either commits, so both insert a pending row. The unified ``reports``
table already closes this race with a partial unique index
(``idx_reports_active_reporter_target``); the legacy ``message_reports`` /
``user_reports`` tables had no equivalent arbiter.

These tests model the lost race deterministically: the second submission goes
straight to the core insert as a worker whose pre-check ran before the
winner committed. It must return the winner's report (idempotent retry), not
create a second pending entry. Controls pin the scope: a different reporter
is not suppressed, and a fresh report is allowed once the previous one is
resolved (the index is partial on ``pending`` only).
"""

import importlib.util
from pathlib import Path

import pytest

from src.core import reports


@pytest.fixture
def reports_module(db):
    """Reports module bound to the test db."""
    reports.setup(db)
    return reports


def _pending_count(db, table, target_column, reporter_id, target_id):
    row = db.fetch_one(
        f"SELECT COUNT(*) AS c FROM {table} WHERE reporter_id = ? "
        f"AND {target_column} = ? AND status = 'pending'",
        (reporter_id, target_id),
    )
    return row["c"]


def _load_migration_023():
    path = (
        Path(reports.__file__).parent.parent
        / "migrations"
        / "migrations"
        / "023_legacy_reports_active_unique.py"
    )
    spec = importlib.util.spec_from_file_location(
        "migration_023_legacy_reports_active_unique", path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_racing_duplicate_message_report_returns_winner(reports_module, db):
    winner = reports_module.report_message(1, 100, 200, "spam")
    # Losing worker: its find_open check saw no pending row because the
    # winner had not committed yet; the core insert is where it lands.
    loser = reports_module.report_message(1, 100, 200, "spam")

    assert loser.id == winner.id
    assert _pending_count(db, "message_reports", "message_id", 1, 100) == 1


def test_racing_duplicate_user_report_returns_winner(reports_module, db):
    winner = reports_module.report_user(1, 2, "spam")
    loser = reports_module.report_user(1, 2, "spam")

    assert loser.id == winner.id
    assert _pending_count(db, "user_reports", "reported_user_id", 1, 2) == 1


def test_other_reporter_and_resolved_report_are_not_suppressed(reports_module, db):
    first = reports_module.report_message(1, 100, 200, "spam")

    # A different reporter filing against the same message is a distinct
    # submission, never suppressed by reporter 1's pending report.
    other = reports_module.report_message(2, 100, 200, "spam")
    assert other.id != first.id

    # Once reporter 1's report is resolved, reporting again is legitimate:
    # the guard is partial on pending rows only.
    reports_module.review_message_report(first.id, 9, "dismiss")
    again = reports_module.report_message(1, 100, 200, "spam")
    assert again.id != first.id
    assert _pending_count(db, "message_reports", "message_id", 1, 100) == 1
    assert _pending_count(db, "message_reports", "message_id", 2, 100) == 1


def test_migration_023_dedupes_pending_rows_and_adds_unique_indexes(db):
    # Simulate a pre-023 database: drop the guard indexes (fresh schemas
    # already carry them), then stockpile the duplicates the race produced.
    db.execute("DROP INDEX IF EXISTS idx_message_reports_active_reporter_message")
    db.execute("DROP INDEX IF EXISTS idx_user_reports_active_reporter_reported")
    for report_id in (9001, 9002):
        db.execute(
            "INSERT INTO message_reports "
            "(id, message_id, channel_id, reporter_id, reported_user_id, "
            "reason, category, status, reported_at) "
            "VALUES (?, 100, 200, 1, 2, 'spam', 'spam', 'pending', 111)",
            (report_id,),
        )
    for report_id in (9101, 9102):
        db.execute(
            "INSERT INTO user_reports "
            "(id, reported_user_id, reporter_id, reason, category, status, "
            "reported_at) VALUES (?, 2, 1, 'spam', 'spam', 'pending', 111)",
            (report_id,),
        )

    migration = _load_migration_023()
    migration.up(db)
    # Idempotent: a second run must not raise or resurrect duplicates.
    migration.up(db)

    # The earliest pending row per (reporter, target) survives; later
    # duplicates are dismissed, leaving exactly one pending row per group.
    assert _pending_count(db, "message_reports", "message_id", 1, 100) == 1
    assert _pending_count(db, "user_reports", "reported_user_id", 1, 2) == 1
    kept = db.fetch_one("SELECT id FROM message_reports WHERE status = 'pending'")
    assert kept["id"] == 9001

    # The unique indexes are in place: a raw duplicate pending insert fails.
    with pytest.raises(Exception):
        db.execute(
            "INSERT INTO message_reports "
            "(id, message_id, channel_id, reporter_id, reported_user_id, "
            "reason, category, status, reported_at) "
            "VALUES (9003, 100, 200, 1, 2, 'spam', 'spam', 'pending', 222)"
        )
