"""Shared fixtures for report tests."""

import pytest


@pytest.fixture(autouse=True)
def _fresh_report_rate_budget():
    """Give every report test its own rate-limit budget.

    Report submission is throttled per user id by a process-wide counter
    (``reports:submit:<id>`` for the plain routes, ``reports:enhanced:<id>``
    for the enhanced one). Tests in this package call the route handlers
    directly with small fake user ids, so without isolation a later test
    inherits an exhausted bucket from an earlier one and gets a 429 before the
    behaviour under test is even reached.
    """
    from src.core.database.cache.rate_limit import reset_rate_limit_prefix

    reset_rate_limit_prefix("reports:")
    yield
    reset_rate_limit_prefix("reports:")
