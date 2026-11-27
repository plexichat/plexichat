"""Regression: the bot-creation quota uses a SQL COUNT, not full bot rows.

``POST /bot`` enforced ``max_bots_per_user`` by calling ``get_user_bots()``,
which selected every ``auth_bots`` row for the owner and materialized a full
``Bot`` object (decrypting the display name and parsing the permission JSON)
only to compare ``len()`` against the limit. The check needs one integer, so
it now issues a single bounded ``COUNT(*)`` aggregate. These tests pin that
shape while preserving the exact quota semantics.
"""

import uuid
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import BotLimitExceededError


def _new_user(auth_manager):
    from src.utils import encryption

    suffix = uuid.uuid4().hex[:10]
    username = f"aggquota_{suffix}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return auth_manager.register(
            username, f"{username}@example.com", "TestPass123!"
        )


@pytest.mark.auth
class TestCreateBotCountAggregate:
    def test_quota_never_materializes_bot_rows(self, db, auth_manager, monkeypatch):
        user = _new_user(auth_manager)

        def fail_full_load(*args, **kwargs):
            raise AssertionError(
                "create_bot must not materialize full bot rows for the quota"
            )

        from src.core.auth.manager import AuthManager

        monkeypatch.setattr(AuthManager, "get_user_bots", fail_full_load)

        seen = []
        original_one = db.fetch_one

        def recording_one(query, params=()):
            seen.append(query)
            return original_one(query, params)

        monkeypatch.setattr(db, "fetch_one", recording_one)

        suffix = uuid.uuid4().hex[:10]
        for i in range(5):
            auth_manager.create_bot(user.id, f"aggbot_{suffix}_{i}", f"Bot {i}")
        with pytest.raises(BotLimitExceededError):
            auth_manager.create_bot(user.id, f"aggbot_{suffix}_6", "Bot 6")

        bot_count_queries = [
            q for q in seen if "auth_bots" in q.lower() and "count(" in q.lower()
        ]
        assert bot_count_queries, seen
        assert all("owner_id" in q.lower() for q in bot_count_queries)
        assert not any("select * from auth_bots" in q.lower() for q in seen)
