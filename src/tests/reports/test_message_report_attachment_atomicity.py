"""Regression test: message-report submission must be atomic across its
related rows.

``report_message`` writes the primary ``message_reports`` row and then one
``media_hash_reports`` row per attachment checksum. SQLite runs with
``isolation_level=None`` (autocommit), so without an explicit transaction a
failure on any later attachment write leaves the primary report committed but
the attachment hashes missing -- the reported file is never blocked by media
moderation while the report appears fully submitted. This test reproduces that
partial-commit state and asserts the whole submission rolls back.
"""

import pytest

from src.core import reports


class _Result:
    rowcount = 1


class _TxnDB:
    """DB double that models autocommit vs. explicit-transaction writes."""

    def __init__(self, fail_table=None):
        self.fail_table = fail_table
        self.in_transaction = False
        self.pending = []
        self.committed = []

    def execute(self, sql, params=None):
        up = " ".join(sql.split()).upper()
        if self.fail_table and f"INTO {self.fail_table}" in up:
            raise RuntimeError(f"simulated write failure on {self.fail_table}")
        if self.in_transaction:
            self.pending.append((up, params))
        else:
            # Autocommit: the write is durable immediately.
            self.committed.append((up, params))
        return _Result()

    def begin_transaction(self):
        self.in_transaction = True
        self.pending = []

    def commit(self):
        self.committed.extend(self.pending)
        self.pending = []
        self.in_transaction = False

    def rollback(self):
        self.pending = []
        self.in_transaction = False

    def fetch_one(self, sql, params=None):
        return None


class _Attachment:
    def __init__(self, checksum, url):
        self.checksum = checksum
        self.url = url


class _Message:
    def __init__(self, attachments):
        self.attachments = attachments


class _Messaging:
    def __init__(self, attachments):
        self._attachments = attachments

    def get_message(self, reporter_id, message_id):
        return _Message(self._attachments)


def _committed_tables(db):
    tables = []
    for sql, _ in db.committed:
        if "INTO " in sql:
            tables.append(sql.split("INTO ", 1)[1].split(" ", 1)[0])
    return tables


@pytest.fixture
def patched_reports(monkeypatch):
    def _apply(db, attachments):
        monkeypatch.setattr(reports, "_db", db)
        monkeypatch.setattr(reports, "_setup_complete", True)
        monkeypatch.setattr(reports, "_messaging", _Messaging(attachments))
        return reports

    return _apply


def test_attachment_write_failure_rolls_back_primary_report(patched_reports):
    """A failed hash-report insert must not leave the primary report committed."""
    db = _TxnDB(fail_table="MEDIA_HASH_REPORTS")
    reports = patched_reports(
        db,
        [
            _Attachment("a" * 32, "https://cdn.example/a"),
            _Attachment("b" * 32, "https://cdn.example/b"),
        ],
    )

    with pytest.raises(RuntimeError, match="simulated write failure"):
        reports.report_message(1, 2, 3, "spam")

    # The primary report was written first; if the later attachment write
    # failed without a transaction it would still be present here.
    assert "MESSAGE_REPORTS" not in _committed_tables(db)


def test_related_report_writes_commit_together(patched_reports):
    """Happy path: primary report and all attachment hashes are committed."""
    db = _TxnDB(fail_table=None)
    reports = patched_reports(
        db,
        [
            _Attachment("a" * 32, "https://cdn.example/a"),
            _Attachment("b" * 32, "https://cdn.example/b"),
        ],
    )

    report = reports.report_message(1, 2, 3, "spam")

    assert report.id > 0
    assert _committed_tables(db) == [
        "MESSAGE_REPORTS",
        "MEDIA_HASH_REPORTS",
        "MEDIA_HASH_REPORTS",
    ]
