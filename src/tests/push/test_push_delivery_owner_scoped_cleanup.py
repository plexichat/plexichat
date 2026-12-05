"""Delivery-time push token maintenance must stay owner-scoped.

A Web Push subscription is looked up by the blind index of its endpoint. The
four maintenance writes in ``PushManager`` (``last_used_at`` refresh and
invalid-token cleanup on both the sync and async fan-outs) used to key *only*
on ``token_index``. If two accounts ever hold rows for the same shared/legacy
endpoint, delivering to one account silently rewrote or deleted the other
account's subscription.

Pin: a send for user A must never touch user B's row, even when both rows carry
the same token index. Every failure below is an owner-scoped no-op.
"""

import asyncio

import pytest


_OWNER = 11
_OTHER = 22
_ENDPOINT = "https://push.example/shared-subscription"
_STALE = 1


@pytest.fixture
def push_mgr(db):
    from src.core.push import setup as push_module_setup
    from src.core.push.manager import PushManager

    push_module_setup(db, notifications_module=None)
    return PushManager(db, notifications_module=None)


def _seed_shared_subscription(mgr):
    """Model two accounts holding rows for one (shared/legacy) endpoint."""
    index = mgr._token_blind_index(_ENDPOINT)
    for user_id, row_id in ((_OWNER, 1100), (_OTHER, 2200)):
        mgr._db.execute(
            """INSERT INTO push_tokens
               (id, user_id, token, token_index, platform, created_at,
                updated_at, last_used_at)
               VALUES (?, ?, ?, ?, 'web', ?, ?, ?)""",
            (row_id, user_id, _ENDPOINT, index, _STALE, _STALE, _STALE),
        )
    return index


def _rows_by_owner(mgr, index):
    return {
        row["user_id"]: row["last_used_at"]
        for row in mgr._db.fetch_all(
            "SELECT user_id, last_used_at FROM push_tokens WHERE token_index = ?",
            (index,),
        )
    }


@pytest.mark.parametrize("use_async", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize(
    "delivered", [False, True], ids=["invalid-drop", "delivered-touch"]
)
def test_delivery_never_mutates_another_users_subscription(
    push_mgr, monkeypatch, use_async, delivered
):
    index = _seed_shared_subscription(push_mgr)
    monkeypatch.setattr(
        push_mgr,
        "_send_to_platform",
        lambda *args, **kwargs: True if delivered else False,
    )

    if use_async:
        sent = asyncio.run(push_mgr.send_push_async(_OWNER, "t", "b"))
    else:
        sent = push_mgr.send_push(_OWNER, "t", "b")
    assert sent == (1 if delivered else 0)

    rows = _rows_by_owner(push_mgr, index)
    # The recipient's row may be refreshed or dropped; the *other* account's
    # subscription must survive untouched.
    assert _OTHER in rows, "another account's subscription was deleted"
    assert rows[_OTHER] == _STALE, "another account's subscription was rewritten"
