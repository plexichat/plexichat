"""The message-list response derives each message's JSON metadata once.

A list/search page has two stages: ``batch_poll_results`` builds the page's
poll-result map, and ``_message_to_response`` projects each row into the
client response. Both used to call ``json.loads`` on the same stored
``metadata`` string, so a page of N poll-bearing messages paid 2N parses.
The build stage now caches the single parsed dict back on the row and the
projection reuses it; response bytes are unchanged.
"""

import json

import pytest

import src.api as api
from src.api.routes.messages import helpers
from src.api.routes.messages.helpers import _message_to_response, batch_poll_results
from src.core.polls.models import Poll, PollOption, PollResults, PollResultsVisibility

pytestmark = [pytest.mark.messaging, pytest.mark.unit]

POLL_ID = 912
MSG_ID = 1400
VIEWER = 42
RAW_METADATA = json.dumps({"poll_id": POLL_ID, "note": "vote"})


def _poll():
    return Poll(
        id=POLL_ID,
        message_id=MSG_ID,
        question="Q?",
        created_by=7,
        created_at=100,
        ends_at=None,
        ended_at=None,
        allow_multiple_choice=False,
        results_visibility=PollResultsVisibility.ALWAYS,
        options=[
            PollOption(id=10, poll_id=POLL_ID, text="a", position=0),
            PollOption(id=11, poll_id=POLL_ID, text="b", position=1),
        ],
        total_votes=2,
        is_ended=False,
    )


class _CountingPolls:
    """Bulk poll hydrator that counts one batched lookup per page."""

    def __init__(self):
        self.bulk_calls = 0

    def get_results_bulk(self, poll_ids, viewer_user_id):
        self.bulk_calls += 1
        return {
            POLL_ID: PollResults(
                poll=_poll(),
                options=[
                    PollOption(
                        id=10, poll_id=POLL_ID, text="a", position=0, vote_count=2
                    ),
                    PollOption(
                        id=11, poll_id=POLL_ID, text="b", position=1, vote_count=0
                    ),
                ],
                total_votes=2,
                user_voted=True,
                user_votes=[10],
            )
        }


def _message():
    return {
        "id": MSG_ID,
        "author_id": 7,
        "content": "vote!",
        "created_at": 1_700_000_000_000,
        "channel_id": 55,
        "metadata": RAW_METADATA,
        "embeds": [],
    }


def test_poll_metadata_parsed_once_across_batch_and_projection(monkeypatch):
    fake = _CountingPolls()
    monkeypatch.setattr(api, "get_polls", lambda: fake)
    calls = []
    real_loads = helpers.json.loads

    def counting_loads(s, *a, **k):
        if s == RAW_METADATA:
            calls.append(s)
        return real_loads(s, *a, **k)

    monkeypatch.setattr(helpers.json, "loads", counting_loads)

    msg = _message()
    poll_map = batch_poll_results([msg], VIEWER, polls_mod=fake)
    resp = _message_to_response(
        msg,
        viewer_user_id=VIEWER,
        suppress_embeds=False,
        poll_results_data=poll_map,
    )

    # One derivation of the same metadata projection for the whole response;
    # pre-fix this was two (one in the batch build, one in the projection).
    assert len(calls) == 1
    assert fake.bulk_calls == 1
    assert resp.poll is not None
    assert resp.poll_results is not None
    assert resp.poll.id == str(POLL_ID)
    assert resp.metadata == {"poll_id": POLL_ID, "note": "vote"}
