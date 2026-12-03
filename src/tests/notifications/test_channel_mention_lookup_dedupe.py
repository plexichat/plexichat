"""Regression: channel-mention validation resolves each channel once.

``validate_mentions`` used to call ``channel_exists`` (a raw
``SELECT 1 FROM srv_channels WHERE id = ?``) for every CHANNEL mention, so a
message naming the same channel twice paid two identical round trips. Each
distinct channel is now resolved once per validation call with a per-call
memo, mirroring the role/user dedupe already in place. Fail-closed semantics
(missing channel is invalid) and the self-channel mass-mention gate are
unchanged.
"""

import pytest

from src.core.notifications.manager.mention_validator import MentionValidationMixin
from src.core.notifications.models import Mention, MentionType


class _CountingDB:
    """Minimal DB stub that counts ``srv_channels`` existence lookups."""

    def __init__(self, channels):
        self._channels = channels
        self.channel_selects = 0

    def fetch_one(self, sql, params=()):
        if "FROM srv_channels" in sql:
            self.channel_selects += 1
            cid = params[0]
            return {1: cid} if cid in self._channels else None
        return None


class _Harness(MentionValidationMixin):
    """Just enough of the manager for ``validate_mentions``."""

    def __init__(self, db, servers=None):
        self._db = db
        self._servers = servers

    def _user_exists(self, user_id):
        return True


def _channel_mentions(*ids):
    return [
        Mention(
            mention_type=MentionType.CHANNEL,
            target_id=cid,
            raw_text=f"<#{cid}>",
            start_pos=0,
            end_pos=len(f"<#{cid}>"),
        )
        for cid in ids
    ]


@pytest.mark.notifications
def test_one_channel_lookup_per_distinct_channel():
    """Two distinct valid channel mentions cost two queries, not four."""
    db = _CountingDB({11: True, 22: True})
    result = _Harness(db).validate_mentions(1, _channel_mentions(11, 22), channel_id=5)

    assert len(result) == 2
    assert all(m.valid for m in result)
    assert db.channel_selects == 2


@pytest.mark.notifications
def test_duplicate_channel_mentions_reuse_one_lookup():
    """The same channel mentioned three times still costs a single query."""
    db = _CountingDB({33: True})
    result = _Harness(db).validate_mentions(
        1, _channel_mentions(33, 33, 33), channel_id=5
    )

    assert len(result) == 3
    assert all(m.valid for m in result)
    assert db.channel_selects == 1


@pytest.mark.notifications
def test_missing_channel_fails_closed_after_one_lookup():
    """A missing channel is still rejected after a single shared lookup."""
    db = _CountingDB({})
    result = _Harness(db).validate_mentions(1, _channel_mentions(404, 404))

    assert len(result) == 2
    assert all(m.valid is False for m in result)
    assert all(m.error == "Channel not found" for m in result)
    assert db.channel_selects == 1


@pytest.mark.notifications
def test_self_channel_mass_ping_gate_preserved_with_memo():
    """The self-channel @everyone-equivalent gate still applies per mention."""
    db = _CountingDB({77: True})
    result = _Harness(db).validate_mentions(
        1, _channel_mentions(77, 77), server_id=None, channel_id=77
    )

    assert len(result) == 2
    assert all(m.valid is False for m in result)
    assert all(m.error == "Cannot use @everyone/@here in DMs" for m in result)
    assert db.channel_selects == 1
