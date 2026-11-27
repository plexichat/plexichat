"""SECURITY: core report target ids must be genuine ints, not coercible values.

``report_message`` / ``report_user`` are public core helpers (see the module
README and internal callers) as well as HTTP callees. Their ``message_id`` and
``reported_user_id`` targets were interpolated straight into ``BIGINT``
columns. SQLite gives those columns INTEGER affinity and quietly promotes a
coercible value into a *different, real* id: ``True`` -> ``1``, ``"7"`` -> ``7``,
``2.0`` -> ``2``, ``5.9`` -> ``5``. A direct caller could therefore attribute
a report to an account or message it never named.

Only a plain in-range ``int`` may name a target. ``type()`` (not
``isinstance``) rejects ``bool``, which is an ``int`` subclass.

Run with::

    pytest -n 0 src/tests/reports/test_report_target_strict_int.py
"""

import pytest

from src.core import reports
from src.core.reports import MAX_SNOWFLAKE_ID, _validated_target_id

pytestmark = pytest.mark.unit


class _Result:
    rowcount = 1


class _FakeDB:
    """Minimal DB stub capturing writes without needing a live database."""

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


def test_validated_target_id_accepts_genuine_snowflake_ints():
    assert _validated_target_id(1, "target") == 1
    assert _validated_target_id(2**62, "target") == 2**62
    assert _validated_target_id(MAX_SNOWFLAKE_ID, "target") == MAX_SNOWFLAKE_ID


@pytest.mark.parametrize(
    "bad",
    [
        True,               # bool is an int subclass -> would persist as 1
        False,              # -> 0
        "7",                # INTEGER affinity -> 7
        " 7 ",              # int() would accept and promote
        7.0,                # integral float -> 7
        7.9,                # fractional float -> 7 (different real id)
        -1,                 # not a snowflake
        0,                  # sentinel is only produced internally
        MAX_SNOWFLAKE_ID + 1,
        None,
        b"7",
        [7],
    ],
)
def test_validated_target_id_rejects_coercible_values(bad):
    with pytest.raises(ValueError):
        _validated_target_id(bad, "target")


@pytest.mark.parametrize("bad", [True, False, "7", 7.0, 7.9, -1, 0, MAX_SNOWFLAKE_ID + 1])
def test_report_user_rejects_coerced_target_before_insert(core_reports, bad):
    reports, db = core_reports
    with pytest.raises(ValueError):
        reports.report_user(1, bad, "reason")
    assert db.inserts == []


@pytest.mark.parametrize("bad", [True, "500", 500.0, 500.9, -5, 2**70])
def test_report_message_rejects_coerced_message_id_before_insert(core_reports, bad):
    reports, db = core_reports
    with pytest.raises(ValueError):
        reports.report_message(1, bad, 3, "reason")
    assert db.inserts == []


@pytest.mark.parametrize("bad", [True, "7", 7.9, 0])
def test_report_message_rejects_coerced_reported_user_before_insert(core_reports, bad):
    reports, db = core_reports
    with pytest.raises(ValueError):
        reports.report_message(1, 500, 3, "reason", reported_user_id=bad)
    assert db.inserts == []


def test_report_user_stores_genuine_int_target(core_reports):
    reports, db = core_reports
    report = reports.report_user(1, 2, "reason")
    assert report.reported_user_id == 2
    assert db.inserts[0][1][1] == 2


def test_report_message_stores_genuine_int_targets(core_reports):
    reports, db = core_reports
    report = reports.report_message(1, 500, 3, "reason", reported_user_id=2)
    assert report.message_id == 500
    assert report.reported_user_id == 2
    params = db.inserts[0][1]
    assert params[1] == 500
    assert params[5] == 2


def test_report_message_none_reported_user_still_defaults_to_zero(core_reports):
    reports, db = core_reports
    report = reports.report_message(1, 500, 3, "reason")
    assert report.reported_user_id == 0
    assert db.inserts[0][1][5] == 0
