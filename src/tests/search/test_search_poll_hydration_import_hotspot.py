"""PERF: poll hydration during SEARCH result serialization is import-free per hit.

Both channel search (``routes/messages/search.py``) and global search
(``routes/search.py``) serialize a whole page through the shared
``_message_to_response`` helper. Page-wide poll lookups are already batched
(``batch_poll_results``), so the DB fan-out is flat. The remaining per-item
cost is an ``IMPORT_NAME`` dispatch inside the poll branch of the serializer:

    if results:
        from src.api.routes.polls import _results_to_response

A 100-hit page of poll-bearing messages therefore executes the import
machinery 100 times. This test patches ``builtins.__import__`` (the exact hook
``IMPORT_NAME`` calls) and counts dispatches, the same deterministic technique
used by ``test_message_serialization_no_per_message_imports.py``. It fails on
the current code (one dispatch per poll-bearing hit) and passes once the symbol
is bound at module import time. Result parity is pinned explicitly: hoisting
the import must not change a single response field, and the viewer-bound poll
results path stays intact.
"""

import builtins
from types import SimpleNamespace

import pytest

from src.api.routes.messages.helpers import _message_to_response

pytestmark = [pytest.mark.unit, pytest.mark.search, pytest.mark.messaging]

N_HITS = 8
FIRST_ID = 1000
FIRST_POLL_ID = 3000
VIEWER_ID = 42


def _poll_result(message_id, poll_id):
    option = SimpleNamespace(
        id=poll_id * 10,
        poll_id=poll_id,
        text="A",
        position=0,
        vote_count=2,
    )
    poll = SimpleNamespace(
        id=poll_id,
        message_id=message_id,
        question="Q?",
        created_by=7,
        created_at=1_700_000_000_000,
        ends_at=None,
        ended_at=None,
        allow_multiple_choice=False,
        results_visibility="everyone",
        options=[option],
        total_votes=2,
        is_ended=False,
    )
    return SimpleNamespace(
        poll=poll,
        options=[option],
        total_votes=2,
        user_voted=True,
        user_votes=[option.id],
    )


def _hits():
    messages = []
    poll_map = {}
    for i in range(N_HITS):
        mid = FIRST_ID + i
        poll_id = FIRST_POLL_ID + i
        messages.append(
            {
                "id": mid,
                "author_id": 7,
                "content": "needle",
                "created_at": 1_700_000_000_000 + i,
                "channel_id": 55,
                "metadata": {"poll_id": poll_id},
                "embeds": [],
            }
        )
        poll_map[poll_id] = _poll_result(mid, poll_id)
    return messages, poll_map


def _serialize_all(messages, poll_map):
    return [
        _message_to_response(
            msg,
            viewer_user_id=VIEWER_ID,
            suppress_embeds=False,
            poll_results_data=poll_map,
        )
        for msg in messages
    ]


def _count_imports(messages, poll_map):
    # Warm up so first-time model/schema construction is not attributed to the
    # per-message path we are measuring.
    _serialize_all(*_hits())

    real_import = builtins.__import__
    counter = {"n": 0}

    def counting_import(name, globals=None, locals=None, fromlist=(), level=0):
        counter["n"] += 1
        return real_import(name, globals, locals, fromlist, level)

    builtins.__import__ = counting_import
    try:
        _serialize_all(messages, poll_map)
    finally:
        builtins.__import__ = real_import
    return counter["n"]


def test_poll_hydration_runs_no_imports_per_hit():
    messages, poll_map = _hits()
    # Before the fix: N_HITS import dispatches (one `_results_to_response`
    # import per poll-bearing hit). After: zero, independent of page size.
    assert _count_imports(messages, poll_map) == 0


def test_poll_hydration_output_parity():
    messages, poll_map = _hits()
    responses = _serialize_all(messages, poll_map)
    assert len(responses) == N_HITS
    for i, resp in enumerate(responses):
        assert int(resp.id) == FIRST_ID + i
        assert resp.poll is not None
        assert int(resp.poll.id) == FIRST_POLL_ID + i
        assert resp.poll_results is not None
        assert int(resp.poll_results.total_votes) == 2
        assert resp.poll_results.user_voted is True
