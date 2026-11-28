"""Regression: leaving a group checks remaining participants with a COUNT.

``ConversationService.leave_conversation`` used to decide whether an emptied
conversation should be deleted by calling ``get_user_ids_by_conversation`` with
no bound. That projected one ``msg_participants`` row per remaining member -- a
group can hold thousands -- solely to test emptiness. The verdict now comes
from a scalar ``COUNT(*)``: the same predicate, but one bounded row.

Run with: pytest src/tests/messaging/test_leave_conversation_remaining_count.py -q -n 0
"""

import pytest


@pytest.mark.messaging
class TestLeaveConversationRemainingCount:
    def test_leave_uses_scalar_count_not_full_participant_listing(
        self, db, messaging_manager, three_users, monkeypatch
    ):
        owner, member1, member2 = three_users
        group = messaging_manager.create_group(
            owner.id, "Count Group", [member1.id, member2.id]
        )
        repo = messaging_manager._conversation_svc._participant_svc._repo

        def fail_full_listing(*args, **kwargs):
            raise AssertionError(
                "leave_conversation must not materialize participant rows"
            )

        monkeypatch.setattr(repo, "get_user_ids_by_conversation", fail_full_listing)

        seen = []
        original_one = db.fetch_one

        def recording_one(query, params=()):
            seen.append((query, tuple(params)))
            return original_one(query, params)

        monkeypatch.setattr(db, "fetch_one", recording_one)

        # A member leaves while two participants remain: conversation stays.
        assert messaging_manager.leave_conversation(member1.id, group.id) is True

        count_queries = [
            (q, p)
            for q, p in seen
            if "msg_participants" in q.lower() and "count(" in q.lower()
        ]
        assert count_queries, seen
        assert all("conversation_id" in q.lower() for q, _ in count_queries)
        assert messaging_manager.get_conversation(group.id, owner.id) is not None

    def test_count_by_conversation_returns_scalar(
        self, db, messaging_manager, two_users
    ):
        user1, user2 = two_users
        dm = messaging_manager.create_dm(user1.id, user2.id)
        repo = messaging_manager._conversation_svc._participant_svc._repo
        count = repo.count_by_conversation(dm.id)
        assert count == 2
        assert isinstance(count, int)
