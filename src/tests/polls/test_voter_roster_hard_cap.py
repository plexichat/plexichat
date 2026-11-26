"""Regression: GET /polls/{id}/voters must not load an unbounded roster.

The listing used to run ``SELECT user_id FROM poll_voters WHERE poll_id = ?
ORDER BY user_id`` with no LIMIT and serialize every voter id. The manager now
caps the page size and walk depth when the route supplies limit/offset, while
the internal no-limit path is preserved for callers needing the full roster.
"""

import asyncio
import inspect
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.api.routes import polls as routes
from src.core.polls.manager.rosters import (
    MAX_POLL_VOTERS_OFFSET,
    MAX_POLL_VOTERS_PAGE,
    RosterMixin,
)
from src.core.polls.models import PollResultsVisibility
from src.core.security.hardening import HardeningViolation

POLL = 4242
VOTER = 99

POLL_ROW = {
    "message_id": 1,
    "created_by": 100,
    "results_visibility": PollResultsVisibility.ALWAYS.value,
    "ended_at": None,
    "ends_at": None,
}


def _user():
    return SimpleNamespace(user_id=100)


def _call(method, **kwargs):
    result = method(**kwargs)
    return asyncio.run(result) if inspect.isawaitable(result) else result


class _CountingDB:
    def __init__(self):
        self.calls = []

    def fetch_one(self, query, params=None):
        return dict(POLL_ROW)

    def fetch_all(self, query, params=None):
        self.calls.append((" ".join(query.split()), params))
        return [{"user_id": VOTER}]


class _Mgr(RosterMixin):
    def __init__(self, db):
        self._db = db

    def _require_messaging(self):
        return object()


def _voters(mgr, **kwargs):
    with patch(
        "src.core.polls.manager.rosters._can_view_poll_message", return_value=True
    ):
        return mgr.get_voters(POLL, 100, **kwargs)


def test_voter_page_query_is_hard_capped():
    db = _CountingDB()
    mgr = _Mgr(db)
    assert _voters(mgr, limit=MAX_POLL_VOTERS_PAGE, offset=7) == [VOTER]
    query, params = db.calls[-1]
    assert "LIMIT ? OFFSET ?" in query
    assert params == (POLL, MAX_POLL_VOTERS_PAGE, 7)


def test_oversized_limit_and_offset_are_rejected():
    db = _CountingDB()
    mgr = _Mgr(db)
    with pytest.raises(HardeningViolation):
        _voters(mgr, limit=MAX_POLL_VOTERS_PAGE + 1)
    with pytest.raises(HardeningViolation):
        _voters(mgr, offset=MAX_POLL_VOTERS_OFFSET + 1)
    assert db.calls == []


def test_no_limit_path_stays_unbounded_for_internal_callers():
    db = _CountingDB()
    mgr = _Mgr(db)
    assert _voters(mgr) == [VOTER]
    query, params = db.calls[-1]
    assert "LIMIT" not in query.upper()
    assert params == (POLL,)


def test_route_forwards_bounded_params():
    class _Polls:
        def __init__(self):
            self.calls = []

        def get_voters(self, poll_id, user_id, limit=None, offset=0):
            self.calls.append((poll_id, user_id, limit, offset))
            return [VOTER]

    polls = _Polls()
    with patch("src.api.get_polls", return_value=polls):
        result = _call(
            routes.get_poll_voters,
            poll_id=str(POLL),
            current_user=_user(),
            limit=25,
            offset=5,
        )
    assert len(result) == 1
    assert polls.calls == [(POLL, 100, 25, 5)]


def test_route_query_params_have_hard_cap():
    params = inspect.signature(routes.get_poll_voters).parameters
    limit_meta = params["limit"].default.metadata
    offset_meta = params["offset"].default.metadata
    assert any(getattr(m, "le", None) == 200 for m in limit_meta)
    assert any(getattr(m, "ge", None) == 1 for m in limit_meta)
    assert any(getattr(m, "le", None) == 1_000_000 for m in offset_meta)
    assert any(getattr(m, "ge", None) == 0 for m in offset_meta)
