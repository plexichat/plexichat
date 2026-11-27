"""REGRESSION: single-message reaction reads need a live per-channel view gate.

Both reaction GET routes (``GET .../reactions`` and ``GET .../reactions/{emoji}``)
authorize with ``ReactionManager.can_access_message``. That gate used to accept
server membership/participation alone, even though participation is seeded for
every server member independent of ``messages.read``. A member denied view on a
private channel could therefore keep reading its reaction aggregate and reactor
roster from a warm response cache. Pin the same fail-closed per-channel view
gate the reaction write routes apply, while leaving genuine DMs intact.

Run with: pytest -n 0 -q src/tests/reactions/test_reaction_read_channel_view_gate.py
"""

import pytest

from src.core.reactions.manager.permissions import ReactionPermissionsMixin

pytestmark = [pytest.mark.unit, pytest.mark.security]

USER = 42
MSG = 5000
CONV = 7000
CHANNEL = 6000
SERVER = 7


class _Gate(ReactionPermissionsMixin):
    """Minimal mixin host; only the collaborators the gate consults are stubbed."""

    def __init__(self, *, participant=True, can_read=False, channel=True,
                 lookup_raises=False):
        self.participant = participant
        self.can_read = can_read
        self.channel = channel
        self.lookup_raises = lookup_raises

    def _get_message(self, mid):
        return {"id": mid, "conversation_id": CONV}

    def _conversation_is_tombstoned(self, conv):
        return False

    def _is_participant(self, conv, uid):
        return self.participant

    def _get_channel_for_conversation(self, conv):
        if self.lookup_raises:
            raise RuntimeError("channel store unavailable")
        if self.channel is True:
            return {"id": CHANNEL, "server_id": SERVER}
        if self.channel == "no_server":
            return {"id": CHANNEL}
        return None  # genuine DM/group: no backing server channel

    def _check_server_permission(self, uid, sid, cid, permission=None):
        return permission == "messages.read" and bool(self.can_read)


def _can(gate):
    return gate.can_access_message(USER, MSG)


def test_server_channel_read_denied_is_blocked():
    """Pre-fix: participation alone granted the read; must now fail closed."""
    assert _can(_Gate(participant=True, can_read=False)) is False


def test_channel_lookup_error_fails_closed():
    """An unproven backing-channel lookup must never grant a private read."""
    assert _can(_Gate(participant=True, lookup_raises=True)) is False


def test_channel_without_server_fails_closed():
    """A channel row that cannot prove an owning server grants nothing."""
    assert _can(_Gate(participant=True, channel="no_server")) is False


def test_server_channel_read_granted_still_allowed():
    """Control: a live messages.read grant keeps the response shape intact."""
    assert _can(_Gate(participant=True, can_read=True)) is True


def test_genuine_dm_still_allowed():
    """Control: DM participation semantics are untouched."""
    assert _can(_Gate(participant=True, channel=None)) is True


def test_non_participant_still_denied():
    """Control: participation remains a necessary condition."""
    assert _can(_Gate(participant=False, can_read=True)) is False
