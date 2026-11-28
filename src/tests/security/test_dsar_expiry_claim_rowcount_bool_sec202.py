"""SEC-202: a bool rowcount must not authorize a lost DSAR expiry claim.

``DSARHarvester._claim_expired_rows`` decides the single winner with a
conditional UPDATE plus its affected-row count. The guard accepted ``True``
because ``isinstance(True, int)`` is true and ``True < 1`` is false, so a
driver/wrapper reporting ``True`` let a node that had actually lost the race
to a sibling collect and scrub another node's export.

The post-claim confirmation SELECT is the fallback claimant. For every
expected-deny case it is forced to fail (raise) if reached, so a fail-open in
the guard cannot be masked by the fallback still handing out a claim. Only an
affirmative int ``1`` may reach it.

Run with: .venv/bin/pytest <this file> -q -n 0
"""

from pathlib import Path
from types import SimpleNamespace

import pytest

from src.core.dsar.harvester import DSARHarvester

pytestmark = [pytest.mark.security, pytest.mark.unit]

REQUEST_ID = 8712345001
NOW = 1_700_000_000

_MATRIX = [
    (None, []),
    (-1, []),
    (0, []),
    (False, []),
    (True, []),
    (1, [REQUEST_ID]),
]


class _ClaimDB:
    """Report a controlled rowcount for the claim UPDATE only."""

    def __init__(self, reported_rowcount, allow_fallback):
        self.reported_rowcount = reported_rowcount
        self.allow_fallback = allow_fallback
        self.fallback_calls = 0

    def execute(self, query, params=(), auto_commit=True):
        if "SET status = 'expiring'" in query and "claim_token" in query:
            return SimpleNamespace(rowcount=self.reported_rowcount)
        raise AssertionError(f"unexpected execute: {query}")

    def fetch_all(self, query, params=()):
        if "claim_token" in query and "SELECT id" in query:
            self.fallback_calls += 1
            if not self.allow_fallback:
                raise AssertionError("fallback claimant reached after denied guard")
            return [{"id": REQUEST_ID}]
        raise AssertionError(f"unexpected fetch_all: {query}")


@pytest.mark.parametrize("reported_rowcount, expected_won", _MATRIX)
def test_claim_rowcount_matrix(reported_rowcount, expected_won):
    expect_claim = bool(expected_won)
    db = _ClaimDB(reported_rowcount, allow_fallback=expect_claim)
    node = DSARHarvester(db)

    token, won = node._claim_expired_rows([REQUEST_ID], NOW)

    assert won == expected_won
    assert isinstance(token, str) and token
    assert db.fallback_calls == int(expect_claim)


def test_guard_source_excludes_bool():
    source = (
        Path(__file__).resolve().parents[3] / "src/core/dsar/harvester.py"
    ).read_text()
    start = source.index("    def _claim_expired_rows(")
    end = source.index("    def _finish_expiry_claims(", start)
    body = source[start:end]
    assert "isinstance(rowcount, int)" in body
    assert "isinstance(rowcount, bool)" in body
    assert "rowcount < 1" in body
