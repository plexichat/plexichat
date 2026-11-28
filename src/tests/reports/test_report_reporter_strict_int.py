"""SECURITY: the report audit actor must be a genuine snowflake id.

``report_message`` / ``report_user`` are public core helpers (see the module
README). They already validate their *target* ids, but ``reporter_id`` -- the
actor recorded on the report and on any auto-generated media hash reports --
was written verbatim into a ``BIGINT`` column. SQLite's INTEGER affinity
promotes coercible values into a *different, real* account id (``True`` -> 1,
``"7"`` -> 7, ``7.9`` -> 7), so a direct caller could misattribute a report to
an account that never filed it. Only a genuine id may name the audit actor;
canonical decimal strings (the HTTP layer's ``SnowflakeID``) are normalised.

Run with: pytest -n 0 src/tests/reports/test_report_reporter_strict_int.py
"""

import pytest

from src.api.schemas.common import SnowflakeID
from src.core import reports
from src.core.reports import MAX_SNOWFLAKE_ID, _validated_actor_id

pytestmark = pytest.mark.unit


class _Result:
    rowcount = 1


class _FakeDB:
    """DB stub capturing writes without needing a live database."""

    def __init__(self):
        self.inserts = []

    def execute(self, sql, params=None):
        self.inserts.append((sql, params))
        return _Result()

    def fetch_one(self, sql, params=None):
        return None


@pytest.fixture
def core_reports(monkeypatch):
    db = _FakeDB()
    monkeypatch.setattr(reports, "_db", db)
    monkeypatch.setattr(reports, "_setup_complete", True)
    monkeypatch.setattr(reports, "_messaging", None)
    return reports, db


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


def test_validated_actor_id_accepts_genuine_ids():
    assert _validated_actor_id(1, "reporter_id") == 1
    assert _validated_actor_id(2**62, "reporter_id") == 2**62
    assert _validated_actor_id(MAX_SNOWFLAKE_ID, "reporter_id") == MAX_SNOWFLAKE_ID
    # The HTTP layer passes a SnowflakeID (a str subclass); canonical decimal
    # strings are accepted and normalised to a genuine int.
    assert _validated_actor_id("7", "reporter_id") == 7
    assert (
        _validated_actor_id(SnowflakeID("9007199254740993"), "reporter_id")
        == 9007199254740993
    )


@pytest.mark.parametrize(
    "bad",
    [
        True,               # bool is an int subclass -> persists as 1
        False,              # -> 0
        7.0,                # integral float -> 7
        7.9,                # fractional float -> 7 (a different real id)
        -1,                 # not a snowflake
        0,                  # not a valid actor id
        MAX_SNOWFLAKE_ID + 1,
        None,
        b"7",
        [7],
        " 7 ",              # whitespace would be coerced by int()
        "7.0",              # float-shaped string
        "1,2",              # injected id list
        "",
    ],
)
def test_validated_actor_id_rejects_coercible_values(bad):
    with pytest.raises(ValueError):
        _validated_actor_id(bad, "reporter_id")


@pytest.mark.parametrize("bad", [True, False, 7.9, -1, 0, MAX_SNOWFLAKE_ID + 1])
def test_report_user_rejects_forged_reporter_before_insert(core_reports, bad):
    reports, db = core_reports
    with pytest.raises(ValueError):
        reports.report_user(bad, 2, "reason")
    assert db.inserts == []


@pytest.mark.parametrize("bad", [True, False, 7.9, -1, 0, MAX_SNOWFLAKE_ID + 1])
def test_report_message_rejects_forged_reporter_before_insert(core_reports, bad):
    reports, db = core_reports
    with pytest.raises(ValueError):
        reports.report_message(bad, 500, 3, "reason")
    assert db.inserts == []


def test_report_user_stores_genuine_actor(core_reports):
    reports, db = core_reports
    report = reports.report_user(SnowflakeID("7"), 2, "reason")
    assert report.reporter_id == 7
    assert type(report.reporter_id) is int
    # user_reports INSERT order: (id, reported_user_id, reporter_id, ...).
    assert db.inserts[0][1][2] == 7


def test_report_message_stores_genuine_actor_even_for_hash_reports(
    core_reports, monkeypatch
):
    reports, db = core_reports
    monkeypatch.setattr(
        reports,
        "_messaging",
        _Messaging([_Attachment("a" * 32, "https://cdn.example/a")]),
    )
    report = reports.report_message(SnowflakeID("7"), 500, 3, "reason")
    assert report.reporter_id == 7
    assert type(report.reporter_id) is int
    tables = [sql.upper().split("INTO ", 1)[1].split(" ", 1)[0] for sql, _ in db.inserts]
    assert tables == ["MESSAGE_REPORTS", "MEDIA_HASH_REPORTS"]
    # message_reports: (id, message_id, channel_id, server_id, reporter_id, ...)
    assert db.inserts[0][1][4] == 7
    # media_hash_reports: (id, hash_value, reporter_id, ...)
    assert db.inserts[1][1][2] == 7
