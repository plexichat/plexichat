"""Cross-worker mute/deafen propagation in the shared voice-state registry.

``voice_states`` is the registry every worker reads and writes, while
``VoiceLookupCache`` is a short-TTL cache *per process*. ``set_self_deaf``
read the cached row and wrote its ``self_mute`` back to the shared table, so
undeafening replayed a stale snapshot and silently undid a mute a sibling
worker had applied inside that TTL window. If a sibling had removed the row
instead, the post-write assertion raised ``AssertionError`` rather than the
documented ``UserNotInChannelError``.

These tests drive two manager instances over one database - the two-worker
shape - and pin that undeafening never rewrites ``self_mute`` from a stale
local snapshot while deafening still forces mute.
"""

import pytest

from src.core.voice.exceptions import UserNotInChannelError
from src.core.voice.manager import VoiceManager


def _sibling_worker(db, servers):
    """A second ``VoiceManager`` over the same shared database.

    Each manager owns its own ``VoiceLookupCache``, exactly like two backend
    workers sharing one ``voice_states`` table.
    """
    return VoiceManager(db, servers_module=servers)


@pytest.mark.voice
class TestCrossWorkerMuteDeafen:
    def test_undeafen_does_not_clobber_sibling_worker_mute(self, server_with_voice):
        (
            owner,
            member1,
            member2,
            server,
            voice_channel,
            stage_channel,
            servers,
            voice,
        ) = server_with_voice
        sibling = _sibling_worker(voice.db, servers)

        voice.join_channel(member1.id, voice_channel.id)
        # Warm THIS worker's cache with the pre-mute snapshot.
        assert voice.get_voice_state(member1.id).self_mute is False

        # The sibling worker mutes the shared row. This worker cannot observe
        # it because its cache entry is still warm.
        sibling.set_self_mute(member1.id, True)

        state = voice.set_self_deaf(member1.id, False)

        # Undeafening must preserve the shared mute bit.
        assert state.self_mute is True
        assert voice.get_voice_state(member1.id).self_mute is True

    def test_deafen_still_forces_mute(self, server_with_voice):
        (
            owner,
            member1,
            member2,
            server,
            voice_channel,
            stage_channel,
            servers,
            voice,
        ) = server_with_voice
        voice.join_channel(member1.id, voice_channel.id)

        state = voice.set_self_deaf(member1.id, True)

        assert state.self_deaf is True
        assert state.self_mute is True

    def test_undeafen_after_sibling_leave_raises_not_asserts(self, server_with_voice):
        (
            owner,
            member1,
            member2,
            server,
            voice_channel,
            stage_channel,
            servers,
            voice,
        ) = server_with_voice
        sibling = _sibling_worker(voice.db, servers)

        voice.join_channel(member1.id, voice_channel.id)
        # Warm this worker's cache; the sibling then removes the shared row.
        assert voice.get_voice_state(member1.id) is not None
        sibling.leave_channel(member1.id)

        with pytest.raises(UserNotInChannelError):
            voice.set_self_deaf(member1.id, False)
