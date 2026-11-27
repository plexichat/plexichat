"""Private-thread gateway fan-out must re-authorize its member snapshot LIVE.

A private THREAD_CREATE / THREAD_UPDATE / THREAD_DELETE payload carries the
thread's name, owner and existence. The emitter resolves the thread's member
set once (``_thread_audience``) and hands it to the gateway as an explicit
``user_ids`` snapshot. Those frames carry only ``guild_id`` in ``d``, so the
dispatcher's LIVE gate derives a ``(guild_id, None)`` scope and re-checks
guild membership -- it has no thread dimension to re-check. A member removed
from the thread between snapshot resolution and the actual socket send kept
receiving the private frame on their open socket. Re-resolve the thread's
CURRENT member set at the delivery boundary and withhold removed principals.
"""

import pytest

PRIVATE_THREAD_ID = 111
GUILD_ID = 222
CHANNEL_ID = 333
SNAPSHOT_MEMBERS = [1, 2, 3]
STILL_MEMBERS = [1, 2]


@pytest.fixture
def dispatch_spy(monkeypatch):
    """Capture (event, routing kwargs) passed to events.dispatch."""
    from src.core import events

    captured = []

    monkeypatch.setattr(events, "is_setup", lambda: True)

    def _dispatch(event, **kwargs):
        captured.append((event, kwargs))
        return 1

    monkeypatch.setattr(events, "dispatch", _dispatch)
    return captured


@pytest.fixture
def membership_revoked_before_send(monkeypatch):
    """Model a member removal between audience resolution and socket send.

    The first member lookup is the emit-time snapshot; every later lookup is
    the authoritative live view (user 3 has been removed from the thread).
    """
    from src.core import threads
    from src.core.threads.models import ThreadType

    calls = []

    def _members(thread_id):
        calls.append(thread_id)
        return list(SNAPSHOT_MEMBERS) if len(calls) == 1 else list(STILL_MEMBERS)

    monkeypatch.setattr(threads, "is_setup", lambda: True)
    monkeypatch.setattr(threads, "get_thread_member_user_ids", _members)
    monkeypatch.setattr(
        threads, "get_thread_type_value", lambda tid: ThreadType.PRIVATE.value
    )
    return calls


def _private_payload():
    return {
        "id": str(PRIVATE_THREAD_ID),
        "guild_id": str(GUILD_ID),
        "parent_id": str(CHANNEL_ID),
        "owner_id": "1",
        "name": "secret planning",
        "thread_type": "private",
    }


def test_private_thread_create_rechecks_members_at_delivery(
    dispatch_spy, membership_revoked_before_send
):
    from src.core.events.gateway_emit import emit_thread_create

    emit_thread_create(_private_payload())

    assert len(dispatch_spy) == 1
    _event, kwargs = dispatch_spy[0]
    assert kwargs.get("user_ids") == STILL_MEMBERS
    assert kwargs.get("server_id") is None
    assert kwargs.get("channel_id") is None


def test_private_thread_update_rechecks_members_at_delivery(
    dispatch_spy, membership_revoked_before_send
):
    from src.core.events.gateway_emit import emit_thread_update

    emit_thread_update(_private_payload())

    assert len(dispatch_spy) == 1
    _event, kwargs = dispatch_spy[0]
    assert kwargs.get("user_ids") == STILL_MEMBERS


def test_private_thread_delete_rechecks_members_at_delivery(
    dispatch_spy, membership_revoked_before_send
):
    from src.core.events.gateway_emit import emit_thread_delete

    emit_thread_delete(
        PRIVATE_THREAD_ID, guild_id=GUILD_ID, parent_id=CHANNEL_ID
    )

    assert len(dispatch_spy) == 1
    _event, kwargs = dispatch_spy[0]
    assert kwargs.get("user_ids") == STILL_MEMBERS


def test_private_thread_recheck_fails_closed_when_authority_raises(
    dispatch_spy, monkeypatch
):
    """A raising live lookup must withhold the whole private frame."""
    from src.core import threads
    from src.core.events.gateway_emit import emit_thread_create

    calls = []

    def _members(thread_id):
        calls.append(thread_id)
        if len(calls) == 1:
            return list(SNAPSHOT_MEMBERS)
        raise RuntimeError("thread membership store unavailable")

    monkeypatch.setattr(threads, "is_setup", lambda: True)
    monkeypatch.setattr(threads, "get_thread_member_user_ids", _members)
    monkeypatch.setattr(
        threads,
        "get_thread_type_value",
        lambda tid: "private",
    )

    emit_thread_create(_private_payload())

    assert len(dispatch_spy) == 1
    _event, kwargs = dispatch_spy[0]
    assert kwargs.get("user_ids") == []
