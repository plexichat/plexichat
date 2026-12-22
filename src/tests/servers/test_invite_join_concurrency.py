"""Concurrent redemption of a limited-use invite grants exactly the cap.

``MemberInviteMixin.use_invite`` decides consumption with one guarded
``UPDATE ... AND (max_uses = 0 OR uses < max_uses)`` inside a write
transaction (SQLite ``BEGIN IMMEDIATE`` serialises the writers). The early
``uses >= max_uses`` read is only a fast-fail courtesy: two redeemers can both
pass it before either writes. This test parks both workers there -- in
``verify_invite_creator_active``, which runs after the row read but before the
early cap check -- and then releases them together, so the losing worker can
only be stopped by the authoritative statement.

Against a check-then-write implementation both workers would add a member and
the invite would be redeemed twice; the assertions below reject that.
"""

import threading

import pytest

from src.core.servers.exceptions import InviteMaxUsesError
from src.core.servers.handlers.members import invites as invites_handler


pytestmark = pytest.mark.unit


def _redeem_concurrently(servers, invite_code, user_ids):
    barrier = threading.Barrier(len(user_ids))
    original = invites_handler.verify_invite_creator_active

    def gated(db, inviter_id, code):
        barrier.wait(timeout=20)
        return original(db, inviter_id, code)

    invites_handler.verify_invite_creator_active = gated
    outcomes = []

    def worker(user_id):
        try:
            servers.use_invite(user_id, invite_code)
        except Exception as exc:  # noqa: BLE001 - collect every outcome
            outcomes.append(exc)
        else:
            outcomes.append(None)

    threads = [threading.Thread(target=worker, args=(uid,)) for uid in user_ids]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
            assert not thread.is_alive(), "a redeemer thread hung"
    finally:
        invites_handler.verify_invite_creator_active = original
    return outcomes


@pytest.mark.parametrize("max_uses", [1, 2])
def test_concurrent_redeem_never_exceeds_max_uses(
    server_with_channels, user_pool, max_uses
):
    server, owner, _admin, _member, _outsider, general, _a, _p, _c, servers = (
        server_with_channels
    )
    joiners = [user_pool.get_user().id for _ in range(max_uses + 2)]
    invite = servers.create_invite(
        user_id=owner.id, channel_id=general.id, max_uses=max_uses
    )

    outcomes = _redeem_concurrently(servers, invite.code, joiners)

    successes = [o for o in outcomes if o is None]
    cap_errors = [o for o in outcomes if isinstance(o, InviteMaxUsesError)]
    assert len(successes) == max_uses, outcomes
    assert len(cap_errors) == len(joiners) - max_uses, outcomes

    row = servers.db.fetch_one(
        "SELECT uses FROM srv_invites WHERE code = ?",
        (invites_handler.hash_invite_code(invite.code),),
    )
    assert row["uses"] == max_uses
    joined = servers.db.fetch_one(
        "SELECT COUNT(*) AS c FROM srv_members WHERE server_id = ? AND user_id IN (%s)"
        % ",".join("?" for _ in joiners),
        (server.id, *joiners),
    )
    assert joined["c"] == max_uses
