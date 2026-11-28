"""Scheduled-dispatch claim: a bool rowcount must not authorize a lost claim.

``bool`` subclasses ``int``, so the old guard
``isinstance(rowcount, int) and rowcount >= 1`` accepted ``True``. A cursor
wrapper that reports boolean success instead of the affected-row count would
therefore let a losing node claim (and post) an already-claimed row.

Run with: pytest src/tests/security/test_scheduled_claim_rowcount_bool_fail_closed.py -q -n 0
"""

import inspect

import pytest

from src.core.messaging.services.scheduled import ScheduledMessageService

SCHEDULED_ID = 987654


class _ClaimCursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount

    def close(self):
        pass


class _ClaimDB:
    """Only the claim UPDATE matters; return a controlled rowcount for it."""

    def __init__(self, rowcount):
        self.rowcount = rowcount
        self.executed = []

    def execute(self, query, params=(), auto_commit=True):
        self.executed.append((query, params))
        return _ClaimCursor(self.rowcount)

    def fetch_one(self, query, params=()):
        return None

    def fetch_all(self, query, params=()):
        return []


@pytest.mark.security
@pytest.mark.parametrize(
    "reported, expected",
    [
        (None, False),
        (-1, False),
        (0, False),
        (False, False),
        (True, False),   # bool is an int subclass: the actual bypass
        (1, True),
    ],
    ids=["none", "negative", "zero", "false", "true", "one"],
)
def test_claim_rowcount_matrix(reported, expected):
    db = _ClaimDB(reported)
    node = ScheduledMessageService(db)
    assert node._claim_for_dispatch(SCHEDULED_ID) is expected


def test_claim_guard_excludes_bool_in_committed_source():
    source = inspect.getsource(ScheduledMessageService._claim_for_dispatch)
    assert "isinstance(rowcount, int)" in source
    assert "not isinstance(rowcount, bool)" in source
    assert "rowcount >= 1" in source
