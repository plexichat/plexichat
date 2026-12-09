"""Perf guard: both send-time DM gates share one snapshot per message.

``send_message`` runs two fail-closed DM gates back to back: the block-state
gate (``_enforce_dm_block_rules``) and the recipient relationship/privacy gate
(``_enforce_dm_recipient_privacy``). Each used to re-read the same conversation
row and the same participant set, so one DM message paid two ``get_by_id`` and
two ``get_participant_ids`` lookups on the hot path that also feeds the DM-spam
check. They now receive one per-send snapshot.

Assertions are scalar call counts and argument values plus the deny/allow
verdicts; no timing measurements.
"""

import pytest

from src.core.messaging.exceptions import ConversationAccessDeniedError

pytestmark = pytest.mark.messaging


@pytest.fixture
def wired_relationships(db):
    from src.core import relationships

    previous_manager = relationships._manager
    previous_setup = relationships._setup_complete
    relationships.setup(db)
    try:
        yield relationships
    finally:
        relationships._manager = previous_manager
        relationships._setup_complete = previous_setup


def _spy_participant_probe(messaging_manager, monkeypatch):
    """Count ``is_participant`` probes on the send path's participant svc."""
    svc = messaging_manager._message_svc
    participant_svc = svc._participant_svc
    real_probe = participant_svc.is_participant
    seen = {"probe": []}

    def probe_spy(*args, **kwargs):
        seen["probe"].append(args)
        return real_probe(*args, **kwargs)

    monkeypatch.setattr(participant_svc, "is_participant", probe_spy)
    return seen


def _spy(messaging_manager, monkeypatch):
    svc = messaging_manager._message_svc
    conv_repo = svc._conversation_repo
    participant_svc = svc._participant_svc
    real_conv = conv_repo.get_by_id
    real_pids = participant_svc.get_participant_ids
    seen = {"conv": [], "pids": []}

    def conv_spy(*args, **kwargs):
        seen["conv"].append(args[0])
        return real_conv(*args, **kwargs)

    def pids_spy(*args, **kwargs):
        seen["pids"].append(args[0])
        return real_pids(*args, **kwargs)

    monkeypatch.setattr(conv_repo, "get_by_id", conv_spy)
    monkeypatch.setattr(participant_svc, "get_participant_ids", pids_spy)
    return seen


class TestDmSendSharedSnapshot:
    def test_single_dm_send_resolves_rows_once(
        self, messaging_manager, two_users, wired_relationships, monkeypatch
    ):
        sender, recipient = two_users
        dm = messaging_manager.create_dm(sender.id, recipient.id)
        seen = _spy(messaging_manager, monkeypatch)

        msg = messaging_manager.send_message(sender.id, dm.id, "hello")

        assert msg is not None
        assert len(seen["conv"]) == 1
        assert len(seen["pids"]) == 1
        assert seen["conv"][0] == dm.id
        assert seen["pids"][0] == dm.id

    def test_shared_snapshot_still_denies_blocked_pair(
        self, messaging_manager, two_users, wired_relationships, monkeypatch
    ):
        sender, recipient = two_users
        dm = messaging_manager.create_dm(sender.id, recipient.id)
        wired_relationships.block_user(recipient.id, sender.id)
        seen = _spy(messaging_manager, monkeypatch)

        with pytest.raises(ConversationAccessDeniedError):
            messaging_manager.send_message(sender.id, dm.id, "blocked")

        assert len(seen["conv"]) == 1
        assert len(seen["pids"]) == 1

    def test_shared_snapshot_still_denies_friends_only_non_friend(
        self, messaging_manager, two_users, wired_relationships, monkeypatch
    ):
        sender, recipient = two_users
        dm = messaging_manager.create_dm(sender.id, recipient.id)
        messaging_manager._user_settings_svc.update_message_settings(
            recipient.id, allow_dms_from="friends"
        )
        seen = _spy(messaging_manager, monkeypatch)

        with pytest.raises(ConversationAccessDeniedError):
            messaging_manager.send_message(sender.id, dm.id, "not a friend")

        assert len(seen["conv"]) == 1
        assert len(seen["pids"]) == 1

    def test_dm_participant_send_skips_redundant_participant_probe(
        self, messaging_manager, two_users, wired_relationships, monkeypatch
    ):
        # The DM gates already fetch the full participant set once; when the
        # sender is in that set, the separate ``is_participant`` probe (its
        # own conversation-row read plus participant-row exists check) is
        # redundant on the happy path and must not be paid per message.
        sender, recipient = two_users
        dm = messaging_manager.create_dm(sender.id, recipient.id)
        seen = _spy_participant_probe(messaging_manager, monkeypatch)

        msg = messaging_manager.send_message(sender.id, dm.id, "hello")

        assert msg is not None
        assert len(seen["probe"]) == 0

    def test_group_dm_participant_send_skips_redundant_participant_probe(
        self, messaging_manager, wired_relationships, three_users, monkeypatch
    ):
        owner, member, other = three_users
        group = messaging_manager.create_group(owner.id, "Group", [member.id, other.id])
        seen = _spy_participant_probe(messaging_manager, monkeypatch)

        msg = messaging_manager.send_message(member.id, group.id, "hello")

        assert msg is not None
        assert len(seen["probe"]) == 0

    def test_dm_outsider_send_still_denied_via_participant_probe(
        self, messaging_manager, wired_relationships, three_users, monkeypatch
    ):
        sender, recipient, outsider = three_users
        dm = messaging_manager.create_dm(sender.id, recipient.id)
        seen = _spy_participant_probe(messaging_manager, monkeypatch)

        with pytest.raises(ConversationAccessDeniedError):
            messaging_manager.send_message(outsider.id, dm.id, "intrusion")

        # The snapshot alone does not attest membership for a non-member, so
        # the authoritative probe still runs (and still denies) on this path.
        assert len(seen["probe"]) == 1

    def test_server_channel_send_still_uses_participant_probe(
        self, messaging_manager, wired_relationships, server_with_channel, monkeypatch
    ):
        # Server channels are not DM-shaped: the snapshot resolves no
        # participant set for them, so membership stays with the full
        # ``is_participant`` probe (direct row or server membership).
        owner, member1, member2, server, channel, server_manager, _tm = (
            server_with_channel
        )
        seen = _spy_participant_probe(messaging_manager, monkeypatch)

        msg = messaging_manager.send_message(
            member1.id, channel.conversation_id, "hello server"
        )

        assert msg is not None
        assert len(seen["probe"]) == 1
