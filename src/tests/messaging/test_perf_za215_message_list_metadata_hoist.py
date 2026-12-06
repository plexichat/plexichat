"""PERF: message-list metadata/import derivation runs once per response.

The channel/history/pins list path runs ``batch_poll_results`` and
``batch_attachment_file_ids`` over a whole page and then projects every row
through ``_message_to_response``. Both stages used to ``json.loads`` the same
stored metadata string, and the poll branch used to execute an ``IMPORT_NAME``
dispatch per hit. A 100-hit page therefore paid up to three repeated
derivations per poll/attachment-bearing message. These tests pin the
single-derivation, import-free behaviour with scalar assertions and check that
the serialized response fields are unchanged.
"""

import builtins
import json

import pytest

import src.api as api
from src.api.routes.messages import helpers
from src.api.routes.messages.helpers import (
    _message_to_response,
    batch_attachment_file_ids,
    batch_poll_results,
)
from src.core.polls.models import Poll, PollOption, PollResults, PollResultsVisibility

pytestmark = [pytest.mark.unit, pytest.mark.messaging]

POLL_ID = 912
MSG_ID = 1400
ATT_ID = 2500
VIEWER = 42
RAW_POLL_METADATA = json.dumps({"poll_id": POLL_ID, "note": "vote"})
RAW_ATT_METADATA = json.dumps({"file_id": 777, "note": "attached"})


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


class _CountingMedia:
    def __init__(self, bulk_files=None):
        self.bulk_calls = 0
        self.single_calls = 0
        self._bulk_files = bulk_files or {}

    def get_files_by_filenames(self, filenames):
        self.bulk_calls += 1
        return {
            name: type("File", (), {"id": 777})()
            for name in filenames
            if name in self._bulk_files
        }

    def get_file_by_filename(self, filename):
        self.single_calls += 1
        return type("File", (), {"id": 777})()


def _poll_message(metadata):
    return {
        "id": MSG_ID,
        "author_id": 7,
        "content": "vote!",
        "created_at": 1_700_000_000_000,
        "channel_id": 55,
        "metadata": metadata,
        "embeds": [],
    }


def _attachment_message(metadata):
    return {
        "id": MSG_ID,
        "author_id": 7,
        "content": "see attachment",
        "created_at": 1_700_000_000_000,
        "channel_id": 55,
        "attachments": [
            {
                "id": ATT_ID,
                "filename": "a.png",
                "url": "/api/v1/media/attachments/stored-a.png",
                "content_type": "image/png",
                "size": 1,
                "metadata": metadata,
            }
        ],
    }


def _count_loads(monkeypatch, raw):
    calls = []
    real_loads = helpers.json.loads

    def counting_loads(s, *a, **k):
        if s == raw:
            calls.append(s)
        return real_loads(s, *a, **k)

    monkeypatch.setattr(helpers.json, "loads", counting_loads)
    return calls


def test_poll_metadata_parsed_once_across_batch_and_projection(monkeypatch):
    fake = _CountingPolls()
    monkeypatch.setattr(api, "get_polls", lambda: fake)
    calls = _count_loads(monkeypatch, RAW_POLL_METADATA)
    msg = _poll_message(RAW_POLL_METADATA)

    poll_map = batch_poll_results([msg], VIEWER, polls_mod=fake)
    resp = _message_to_response(
        msg,
        viewer_user_id=VIEWER,
        suppress_embeds=False,
        poll_results_data=poll_map,
    )

    assert len(calls) == 1
    assert fake.bulk_calls == 1
    assert resp.metadata == {"poll_id": POLL_ID, "note": "vote"}
    assert resp.poll is not None
    assert int(resp.poll.id) == POLL_ID
    assert resp.poll_results is not None
    assert resp.poll_results.total_votes == 2


def test_attachment_metadata_parsed_once_across_build_and_projection(monkeypatch):
    calls = _count_loads(monkeypatch, RAW_ATT_METADATA)
    media = _CountingMedia()
    msg = _attachment_message(RAW_ATT_METADATA)

    batch_attachment_file_ids([msg], media_mod=media)
    resp = _message_to_response(
        msg, media_mod=media, suppress_embeds=False, viewer_user_id=None
    )

    assert len(calls) == 1
    assert media.bulk_calls == 0
    assert media.single_calls == 0
    assert msg["attachments"][0]["metadata"]["file_id"] == 777
    assert int(resp.attachments[0].id) == ATT_ID
    assert resp.attachments[0].filename == "a.png"


def test_bulk_hydrated_attachment_metadata_parsed_once(monkeypatch):
    raw = json.dumps({"note": "no stored file id"})
    calls = _count_loads(monkeypatch, raw)
    media = _CountingMedia(bulk_files={"stored-a.png": 1})
    msg = _attachment_message(raw)

    batch_attachment_file_ids([msg], media_mod=media)
    resp = _message_to_response(
        msg, media_mod=media, suppress_embeds=False, viewer_user_id=None
    )

    assert len(calls) == 1
    assert media.bulk_calls == 1
    assert media.single_calls == 0
    assert msg["attachments"][0]["metadata"]["file_id"] == 777
    assert int(resp.attachments[0].id) == ATT_ID


def _serialize_hits(messages, poll_map):
    return [
        _message_to_response(
            msg,
            viewer_user_id=VIEWER,
            suppress_embeds=False,
            poll_results_data=poll_map,
        )
        for msg in messages
    ]


def _hit_pages():
    messages = []
    poll_map = {}
    for i in range(6):
        mid = 1000 + i
        pid = 3000 + i
        option = PollOption(id=pid * 10, poll_id=pid, text="a", position=0)
        poll = Poll(
            id=pid,
            message_id=mid,
            question="Q?",
            created_by=7,
            created_at=100,
            options=[option],
            total_votes=2,
        )
        poll_map[pid] = PollResults(
            poll=poll,
            options=[option],
            total_votes=2,
            user_voted=True,
            user_votes=[option.id],
        )
        messages.append(
            {
                "id": mid,
                "author_id": 7,
                "content": "needle",
                "created_at": 1_700_000_000_000 + i,
                "channel_id": 55,
                "metadata": {"poll_id": pid},
                "embeds": [],
            }
        )
    return messages, poll_map


def test_poll_serialization_has_no_per_hit_import():
    messages, poll_map = _hit_pages()
    # Warm up lazy model/schema construction before counting import dispatches.
    _serialize_hits(*_hit_pages())

    real_import = builtins.__import__
    counter = {"n": 0}

    def counting_import(name, globals=None, locals=None, fromlist=(), level=0):
        counter["n"] += 1
        return real_import(name, globals, locals, fromlist, level)

    builtins.__import__ = counting_import
    try:
        responses = _serialize_hits(messages, poll_map)
    finally:
        builtins.__import__ = real_import

    assert counter["n"] == 0
    assert len(responses) == 6
    assert all(int(r.poll.id) == 3000 + i for i, r in enumerate(responses))
    assert all(r.poll_results.total_votes == 2 for r in responses)
