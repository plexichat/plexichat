"""Regression: legacy moderator-queue counts share one whole-table scan.

``GET /admin/moderation/{hash,message,user}-reports/counts`` each ran a
``SELECT status, COUNT(*) ... GROUP BY status`` over the entire, unretained
report table on every request, and the dashboard moderator queue reloads the
counts alongside every list page (and after every review action). Their
enhanced-reports sibling already serves its counts through the short-TTL,
single-flight summary cache; these three did not, so a burst of polls (or a
concurrent burst on a cold cache) re-scanned the whole table per request.

The handlers now route through ``get_or_compute`` under distinct namespaces.
These tests pin that repeated polls collapse to one underlying count, that
the three namespaces never share a value, and that the host/scope gates still
run on every request (including cache hits) before any cached value is served.

Run with: pytest -n 0 src/tests/api/test_admin_report_counts_cache.py
"""

import asyncio
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

import src.api as api
from src.api.routes.admin import _summary_cache
from src.api.routes.admin import moderation as moderation_routes

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _clean_summary_cache():
    _summary_cache.clear()
    yield
    _summary_cache.clear()


class _FakeDB:
    """Weakref-able DB double so the summary cache scopes keys per test."""


class _FakeReports:
    """Counting stand-in for the core reports module."""

    def __init__(self):
        self.message_calls = 0
        self.user_calls = 0

    def get_message_report_counts(self):
        self.message_calls += 1
        return {
            "pending": 3,
            "reviewed": 2,
            "actioned": 1,
            "dismissed": 0,
            "total": 6,
        }

    def get_user_report_counts(self):
        self.user_calls += 1
        return {
            "pending": 10,
            "reviewed": 5,
            "actioned": 4,
            "dismissed": 1,
            "total": 20,
        }


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _gate(monkeypatch):
    calls = []

    def _allow(request, permission):
        calls.append(permission)
        return 1

    monkeypatch.setattr(moderation_routes, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(moderation_routes, "require_admin_permission", _allow)
    # One stable DB double for the whole test: the summary cache scopes its
    # keys to the backing DB, so a fresh object per call would never hit.
    db = _FakeDB()
    monkeypatch.setattr(api, "get_db", lambda: db)
    return calls


def test_message_report_counts_collapse_repeated_polls(monkeypatch):
    gate_calls = _gate(monkeypatch)
    reports = _FakeReports()
    monkeypatch.setattr(
        moderation_routes, "_get_reports_module", lambda: reports
    )

    first = asyncio.run(moderation_routes.get_message_report_counts(_req()))
    second = asyncio.run(moderation_routes.get_message_report_counts(_req()))

    # One whole-table GROUP BY for the burst; both polls see the same totals.
    assert reports.message_calls == 1
    assert first.total == second.total == 6
    assert first.pending == second.pending == 3
    # Authorization is re-checked on every request, cache hits included.
    assert gate_calls == ["reports.read", "reports.read"]


def test_user_and_message_counts_do_not_share_a_value(monkeypatch):
    _gate(monkeypatch)
    reports = _FakeReports()
    monkeypatch.setattr(
        moderation_routes, "_get_reports_module", lambda: reports
    )

    message = asyncio.run(moderation_routes.get_message_report_counts(_req()))
    user = asyncio.run(moderation_routes.get_user_report_counts(_req()))
    # A second poll of each still resolves to its own single computation.
    message2 = asyncio.run(moderation_routes.get_message_report_counts(_req()))
    user2 = asyncio.run(moderation_routes.get_user_report_counts(_req()))

    assert reports.message_calls == 1
    assert reports.user_calls == 1
    assert message.total == message2.total == 6
    assert user.total == user2.total == 20


def test_hash_report_counts_collapse_repeated_polls(monkeypatch):
    gate_calls = _gate(monkeypatch)
    calls = {"n": 0}

    def _counts():
        calls["n"] += 1
        return {
            "pending": 7,
            "blocked": 2,
            "cleared": 1,
            "dismissed": 0,
            "reviewed": 3,
            "total": 13,
        }

    monkeypatch.setattr("src.core.admin.get_hash_report_counts", _counts)

    first = asyncio.run(moderation_routes.get_hash_report_counts(_req()))
    second = asyncio.run(moderation_routes.get_hash_report_counts(_req()))

    assert calls["n"] == 1
    assert first.total == second.total == 13
    assert first.pending == second.pending == 7
    assert gate_calls == ["reports.read", "reports.read"]
