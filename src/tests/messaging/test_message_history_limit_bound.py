"""Bounded-limit regression for the conversation message-history query.

``MessageRepository.get_by_conversation`` passed its ``limit`` straight into
SQL ``LIMIT ?``. SQLite reads a negative limit as *unlimited* and a huge
positive limit materializes every row, so one history read could dump a
whole conversation (full bodies) into memory. The channel-list service
clamps its own pages, but the transcript-export path forwards the
config-derived ``max_messages_per_export`` through this repository
unchanged, and direct repository callers had no bound at all.

The repository now clamps ``limit`` into ``[0, 10_000]`` -- the documented
export ceiling -- mirroring the pin and edit-history repositories. Legit
page sizes (<=100 from the service, <=10,000 from export) are unchanged.
"""

import pytest

from src.core.messaging.repositories.message import (
    _MAX_CONVERSATION_FETCH,
    MessageRepository,
)


class _RecordingDB:
    def __init__(self):
        self.calls = []

    def fetch_all(self, query, params=None):
        self.calls.append((query, params))
        return []

    def fetch_one(self, query, params=None):
        return None


# Vary the conversation id per call so the @cached(ttl=60) tier on
# get_by_conversation cannot serve a previous case's page.
_next_conversation = 77000


def _limit_param(limit):
    global _next_conversation
    _next_conversation += 1
    db = _RecordingDB()
    repo = MessageRepository(db)
    repo.get_by_conversation(_next_conversation, limit=limit)
    assert len(db.calls) == 1
    sql, params = db.calls[0]
    assert "LIMIT ?" in sql
    assert "OFFSET" not in sql.upper()
    return params[-1]


@pytest.mark.messaging
@pytest.mark.parametrize(
    "requested,expected",
    [
        (-1, 0),  # SQLite LIMIT -1 = unlimited: must never reach SQL
        (-(10**12), 0),
        (0, 0),
        (7, 7),
        (100, 100),  # channel-list page cap: unchanged
        (10_000, 10_000),  # documented export ceiling: unchanged
        (10**12, _MAX_CONVERSATION_FETCH),
    ],
)
def test_history_limit_is_bounded_at_repository(requested, expected):
    assert _MAX_CONVERSATION_FETCH == 10_000
    assert _limit_param(requested) == expected


@pytest.mark.messaging
def test_bogus_limit_type_fails_closed_to_empty_page():
    assert _limit_param("not-a-number") == 0
    assert _limit_param(None) == 0
