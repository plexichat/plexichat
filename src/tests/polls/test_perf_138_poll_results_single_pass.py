"""PERF-138: one pass over vote rows yields the same ids, dedup and counts."""

import pytest

from src.core.polls.manager.reading import ReadingMixin
from src.core.polls.models import Poll, PollOption

pytestmark = pytest.mark.polls


class _Reader(ReadingMixin):
    def __init__(self, visible=True):
        self._visible = visible

    def _can_view_results(self, poll, user_voted):
        return self._visible


def _poll():
    return Poll(
        id=1,
        message_id=2,
        question="q",
        created_by=3,
        created_at=0,
        options=[
            PollOption(id=10, poll_id=1, text="a", position=0),
            PollOption(id=20, poll_id=1, text="b", position=1),
            PollOption(id=30, poll_id=1, text="c", position=2),
        ],
        total_votes=9,
    )


def _rows():
    # str values exercise int coercion; duplicate ids exercise last-write-wins;
    # mine rows appear out of order to pin the id list's first-seen ordering.
    return [
        {"option_id": "20", "count": "4", "mine": 0},
        {"option_id": "10", "count": "2", "mine": 1},
        {"option_id": "20", "count": "5", "mine": 1},
        {"option_id": "30", "count": "3", "mine": 0},
        {"option_id": "10", "count": "7", "mine": 0},
    ]


def test_single_pass_preserves_order_dedup_and_all_values():
    result = _Reader(visible=True)._results_from_poll(_poll(), _rows(), 3)

    assert result.user_votes == [10, 20]
    assert result.user_voted is True
    assert [o.id for o in result.options] == [10, 20, 30]
    assert [o.vote_count for o in result.options] == [7, 5, 3]
    assert result.total_votes == 9
    assert result.poll.id == 1


def test_single_pass_hidden_results_keeps_ids_but_hides_counts():
    result = _Reader(visible=False)._results_from_poll(_poll(), _rows(), 3)

    assert result.user_votes == [10, 20]
    assert result.user_voted is True
    assert [o.vote_count for o in result.options] == [None, None, None]
    assert result.total_votes is None


def test_single_pass_with_no_own_votes():
    rows = [{"option_id": 10, "count": 2, "mine": 0}]
    result = _Reader(visible=True)._results_from_poll(_poll(), rows, 3)

    assert result.user_votes == []
    assert result.user_voted is False
    assert [o.vote_count for o in result.options] == [2, 0, 0]
