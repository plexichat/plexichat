"""Delayed automod ban must re-check current membership at execution time.

The async AI-moderation job (``automod.schedule_ai_check``) captures the
offending author's id at broadcast time and runs ``process_violation`` later
under an explicit ``__system_context__`` flag. That flag deliberately bypasses
the permission-checked ``ban_member`` path, so the action executors' ``can_execute``
gates are the only authorization boundary at execution time.
``KickUserAction.can_execute`` and ``TimeoutUserAction.can_execute`` both refuse
a target who is no longer a member, but ``BanUserAction.can_execute`` did not:
a member who left (or was removed by a moderator) while the queued AI check was
pending was still banned on a server they no longer belong to. This pins the
live membership re-check at ban-execution time.
"""

from types import SimpleNamespace

import pytest

from src.core.automod.actions.ban import BanUserAction


def _violation(user_id=7, server_id=1):
    return SimpleNamespace(server_id=server_id, user_id=user_id)


def _ban_action(*, is_member):
    """DB stub: no existing ban, real owner, configurable live membership row."""

    def fetch_one(sql, params):
        if "srv_bans" in sql:
            return None
        if "srv_members" in sql:
            return {"id": 99} if is_member else None
        if "srv_servers" in sql:
            return {"owner_id": 5}
        return None

    return BanUserAction(
        db=SimpleNamespace(fetch_one=fetch_one), servers_module=object()
    )


@pytest.mark.automod
def test_delayed_ban_refuses_target_who_left_the_server():
    """Pre-fix: no membership row is consulted, so the ban is allowed (fail open)."""
    allowed, reason = _ban_action(is_member=False).can_execute(None, _violation())
    assert allowed is False, (
        "stored-payload ban executed with elevated system authority for a "
        "user who is no longer a member: " + str(reason)
    )


@pytest.mark.automod
def test_delayed_ban_still_allows_a_current_member():
    """Control: a genuine current member must still be bannable."""
    allowed, _reason = _ban_action(is_member=True).can_execute(None, _violation())
    assert allowed is True
