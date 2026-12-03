"""Regression: thread-owner self-membership guards must use strict int ids.

``ThreadMembershipMixin.leave_thread`` and ``remove_member`` deny removing the
thread's owner with a loose ``==``:

    if user_id == thread.owner_id:            # leave_thread
    if member_user_id == thread.owner_id:     # remove_member

The actor/target id is caller-supplied and can arrive as a coercible non-int
(e.g. the decimal string ``"123"`` from an event payload or a directly
constructed core call), while ``thread.owner_id`` is the genuine int from the
``thread_threads`` row. Under a loose ``==``, ``"123" == 123`` is False, so the
"owner cannot leave / cannot be removed" guard is skipped. The subsequent
``DELETE FROM thread_members WHERE user_id = ?`` still binds the string to the
INTEGER column, so SQLite removes the *owner's own membership*. That orphans the
thread: ``owner_id`` points at a user who is no longer a member and no one can
manage or delete it -- the same invariant N1413 protected for group DMs, but on
the thread-membership path.

These tests are non-vacuous: against unfixed code the string-id calls succeed
(bypass the self-guard) and leave the thread orphaned.
"""

import pytest

from src.core.threads import PermissionDeniedError


def _member_ids(db, thread_id):
    rows = db.fetch_all(
        "SELECT user_id FROM thread_members WHERE thread_id = ?", (thread_id,)
    )
    return [int(r["user_id"]) for r in rows]


@pytest.mark.threads
class TestOwnerSelfMembershipStrictIds:
    def test_owner_cannot_leave_via_coercible_string_id(self, server_with_channel, db):
        owner, member1, member2, server, channel, servers, threads = server_with_channel
        thread = threads.create_thread(
            user_id=owner.id, channel_id=channel.id, name="Owner Leave Str"
        )

        # Pre-fix: str(owner.id) == owner.id is False under the loose guard, so
        # the owner's membership row is deleted and the thread is orphaned.
        with pytest.raises(PermissionDeniedError):
            threads.leave_thread(str(owner.id), thread.id)

        assert owner.id in _member_ids(db, thread.id), (
            "owner membership was deleted; thread is orphaned"
        )

    def test_owner_cannot_be_removed_via_coercible_string_id(
        self, server_with_moderator, db
    ):
        owner, moderator, member, server, channel, servers, threads = (
            server_with_moderator
        )
        thread = threads.create_thread(
            user_id=owner.id, channel_id=channel.id, name="Owner Remove Str"
        )

        # A moderator holds threads.manage, so the only thing stopping them from
        # stripping the owner is the "cannot remove thread owner" guard. A
        # decimal-string target id naming the owner bypasses it pre-fix.
        with pytest.raises(PermissionDeniedError):
            threads.remove_member(moderator.id, thread.id, str(owner.id))

        assert owner.id in _member_ids(db, thread.id), (
            "owner membership was deleted; thread is orphaned"
        )

    @pytest.mark.parametrize(
        "transform", [lambda oid: str(oid), lambda oid: f" {oid} "]
    )
    def test_coercible_owner_spellings_never_leave(
        self, server_with_channel, db, transform
    ):
        owner, member1, member2, server, channel, servers, threads = server_with_channel
        thread = threads.create_thread(
            user_id=owner.id, channel_id=channel.id, name="Owner Leave Spell"
        )

        with pytest.raises(PermissionDeniedError):
            threads.leave_thread(transform(owner.id), thread.id)
        assert owner.id in _member_ids(db, thread.id)

    def test_int_owner_leave_and_removal_still_blocked(self, server_with_channel, db):
        """Control: the pre-existing strict-int guards remain intact."""
        owner, member1, member2, server, channel, servers, threads = server_with_channel
        thread = threads.create_thread(
            user_id=owner.id, channel_id=channel.id, name="Owner Int Guard"
        )
        threads.join_thread(member1.id, thread.id)

        with pytest.raises(PermissionDeniedError):
            threads.leave_thread(owner.id, thread.id)
        with pytest.raises(PermissionDeniedError):
            threads.remove_member(member1.id, thread.id, owner.id)
        assert owner.id in _member_ids(db, thread.id)

    def test_regular_member_can_still_leave(self, server_with_channel, db):
        """Control: the legitimate non-owner leave path is unchanged."""
        owner, member1, member2, server, channel, servers, threads = server_with_channel
        thread = threads.create_thread(
            user_id=owner.id, channel_id=channel.id, name="Member Leave"
        )
        threads.join_thread(member1.id, thread.id)

        assert threads.leave_thread(member1.id, thread.id) is True
        assert member1.id not in _member_ids(db, thread.id)
        assert owner.id in _member_ids(db, thread.id)
