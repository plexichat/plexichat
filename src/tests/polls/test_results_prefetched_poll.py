"""Mutation result hydration reuses the poll row the write already authorized.

Scalar call-count assertions only; no timing measurements.
"""

from unittest.mock import patch

import pytest

from src.core.polls.exceptions import PollNotFoundError


def test_vote_does_not_reload_the_prefetched_poll(poll_manager, user_with_dm):
    user, _friend, _dm, msg = user_with_dm
    poll = poll_manager.create_poll(user.id, msg.id, "Q?", ["A", "B"])
    option_id = poll.options[0].id

    with (
        patch.object(poll_manager, "get_poll", wraps=poll_manager.get_poll) as get_poll,
        patch.object(
            poll_manager, "can_access_poll", wraps=poll_manager.can_access_poll
        ) as can_access,
    ):
        results = poll_manager.vote(user.id, poll.id, [option_id])

    # The write loaded and authorized the row once; result hydration
    # must not issue a second poll-row read or a second authz gate.
    assert get_poll.call_count == 1
    assert can_access.call_count == 0
    assert results.user_votes == [option_id]
    assert results.total_votes == 1
    assert results.poll.id == poll.id


def test_direct_get_results_keeps_live_fail_closed_gate(poll_manager, user_with_dm):
    user, _friend, _dm, msg = user_with_dm
    poll = poll_manager.create_poll(user.id, msg.id, "Q?", ["A", "B"])

    with patch.object(poll_manager, "can_access_poll", return_value=False):
        with pytest.raises(PollNotFoundError):
            poll_manager.get_results(poll.id, user.id)


def test_mismatched_prefetch_is_ignored_and_re_gated(
    poll_manager, user_with_dm, messaging_manager
):
    user, _friend, dm, msg = user_with_dm
    poll = poll_manager.create_poll(user.id, msg.id, "Q1?", ["A", "B"])
    other_msg = messaging_manager.send_message(user.id, dm.id, "second")
    other = poll_manager.create_poll(user.id, other_msg.id, "Q2?", ["C", "D"])

    with patch.object(
        poll_manager, "get_poll", wraps=poll_manager.get_poll
    ) as get_poll:
        results = poll_manager.get_results(poll.id, user.id, poll=other)

    assert get_poll.call_count == 1
    assert results.poll.id == poll.id
    assert results.poll.question == "Q1?"
