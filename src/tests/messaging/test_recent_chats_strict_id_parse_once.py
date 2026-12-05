"""Strict id parsing on the recent-chat read path is once per value per request.

``LastChatService.get_recent_chats`` validates every row's conversation id in
two passes: once while resolving the row's backing channel and again while
re-keying that resolution to emit the page. ``parse_id`` is a pure strict
snowflake check (ASCII regex + 64-bit bounds), so the second pass repeats
identical work for every row on the page (up to ``MAX_HISTORY`` per request).

These tests count the strict parses and pin one per distinct value, while
keeping the fail-closed behaviour for malformed ids: a value rejected by the
strict gate is still skipped on both passes, never treated as a grant.

Run with:
    pytest src/tests/messaging/test_recent_chats_strict_id_parse_once.py -q -p no:xdist
"""

import pytest

import src.core.messaging.services.last_chat as last_chat_module
from src.core.messaging.services.last_chat import LastChatService


class _DB:
    def __init__(self, rows):
        self._rows = rows

    def fetch_all(self, query, params=()):
        return [dict(row) for row in self._rows]


class _Participants:
    def are_participants_bulk(self, conversation_ids, user_id):
        return {int(cid): True for cid in conversation_ids}

    def is_participant(self, conversation_id, user_id):
        return True


class _NoServerChannels:
    """An unwired server store: every conversation is a genuine DM."""

    _setup_complete = False


def _row(conversation_id):
    return {
        "conversation_id": conversation_id,
        "accessed_at": 1700000000000,
        "unread_count": 0,
        "last_message_at": 1700000000000,
        "last_message_id": 9,
    }


def _service(rows, monkeypatch):
    monkeypatch.setattr(
        LastChatService,
        "_get_servers_module",
        staticmethod(lambda: _NoServerChannels()),
    )
    return LastChatService(_DB(rows), participant_svc=_Participants())


def _count_strict_parses(monkeypatch, rows):
    """Return (result, per-field parse counts) for one recent-chat request."""
    real_parse_id = last_chat_module.parse_id
    calls = {"conversation_id": 0, "channel_id": 0, "other": 0}

    def counting_parse_id(value, field="id"):
        calls[field if field in calls else "other"] += 1
        return real_parse_id(value, field)

    monkeypatch.setattr(last_chat_module, "parse_id", counting_parse_id)
    result = _service(rows, monkeypatch).get_recent_chats(1, limit=10)
    return result, calls


@pytest.mark.messaging
class TestRecentChatsStrictIdParsedOnce:
    def test_each_conversation_id_is_strictly_parsed_once(self, monkeypatch):
        ids = [1001, 1002, 1003, 1004, 1005]
        rows = [_row(cid) for cid in ids]

        result, calls = _count_strict_parses(monkeypatch, rows)

        assert [item["conversation_id"] for item in result] == ids
        # Before the fix the resolution pass and the emission pass each
        # called parse_id for every row: 2 * len(ids).
        assert calls["conversation_id"] == len(ids), (
            f"strict conversation-id parse ran {calls['conversation_id']} times "
            f"for {len(ids)} rows; expected exactly one per value"
        )

    def test_malformed_id_is_skipped_with_one_strict_parse(self, monkeypatch):
        # Underscore separators are rejected by parse_id even though int()
        # accepts them; the row must still not be emitted.
        rows = [_row(1001), _row("1_002"), _row(1003)]

        result, calls = _count_strict_parses(monkeypatch, rows)

        assert [item["conversation_id"] for item in result] == [1001, 1003]
        assert calls["conversation_id"] == len(rows), (
            "each raw value, valid or malformed, must be strictly parsed once"
        )
