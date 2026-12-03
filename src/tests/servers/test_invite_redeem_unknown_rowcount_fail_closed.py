"""Invite redemption must fail closed when the guarded UPDATE's rowcount is unknown.

``use_invite`` decides single-use with one atomic guarded ``UPDATE srv_invites
SET uses = uses + 1 ... AND (max_uses = 0 OR uses < max_uses)``.  The UPDATE
itself picks the winner; the affected-row count is how the caller learns
whether it won.  A driver that cannot report that count (DB-API ``None`` or
``-1``) gives the caller NO proof it won the claim.  Treating "not zero" as a
win lets every replay that reaches the UPDATE grant membership.

The early ``uses >= max_uses`` read is only a fast-fail courtesy.  Two
concurrent requests can both pass it before either UPDATE lands (that is the
TOCTOU window), so the guarded UPDATE's rowcount is the authoritative verdict.
This regression models exactly that: the fake DB applies the real conditional
UPDATE faithfully, but reports ``None``/``-1`` instead of the affected-row
count, and holds both threads at the validation read so both enter the UPDATE.
"""

from __future__ import annotations

import threading
from typing import Any, Optional, Union

import pytest

from src.core.servers.exceptions import InviteMaxUsesError
from src.core.servers.handlers.members.invites import MemberInviteMixin

pytestmark = pytest.mark.unit


class _Mgr:
    def _get_timestamp(self) -> int:
        return 1000

    def _log_audit(self, *args: Any, **kwargs: Any) -> None:
        return None


class _Cursor:
    def __init__(self, rowcount: Optional[int]):
        self.rowcount = rowcount


class _FakeDB:
    """Applies the guarded UPDATE faithfully but can hide its rowcount.

    A barrier on the first two validation reads lets two concurrent redeemers
    both observe ``uses=0`` before either executes the guarded UPDATE, opening
    the real check-then-write window.
    """

    def __init__(self, row: dict, reported_rowcount: Union[int, str]):
        self.row = dict(row)
        self.reported_rowcount = reported_rowcount
        self._lock = threading.Lock()
        self._validation_barrier = threading.Barrier(2, timeout=5)
        self._validation_reads = 0
        self.in_transaction = False

    def begin_transaction(self) -> None:
        with self._lock:
            self.in_transaction = True

    def commit(self) -> None:
        with self._lock:
            self.in_transaction = False

    def rollback(self) -> None:
        with self._lock:
            self.in_transaction = False

    def fetch_one(self, sql: str, params: tuple) -> dict:
        with self._lock:
            self._validation_reads += 1
            first_two = self._validation_reads <= 2
            row = dict(self.row)
        if first_two:
            self._validation_barrier.wait()
        return row

    def execute(self, sql: str, params: tuple) -> _Cursor:
        with self._lock:
            if "uses = uses + 1" in sql:
                _code, guard_now = params
                expired = (
                    self.row["expires_at"] is not None
                    and self.row["expires_at"] <= guard_now
                )
                maxed = (
                    self.row["max_uses"] > 0
                    and self.row["uses"] >= self.row["max_uses"]
                )
                if self.row["revoked"] or expired or maxed:
                    won = 0
                else:
                    self.row["uses"] += 1
                    won = 1
                if self.reported_rowcount == "faithful":
                    return _Cursor(won)
                return _Cursor(self.reported_rowcount)  # type: ignore[arg-type]
            return _Cursor(1)


class _Mixin(MemberInviteMixin):
    def __init__(self, db: _FakeDB, mgr: _Mgr, joined: list):
        self.db = db
        self.manager = mgr
        self.joined = joined

    def add_member(self, server_id, user_id, inviter_id=None, temporary=False):
        self.joined.append((server_id, user_id))
        return ("member", server_id, user_id)


def _row() -> dict:
    return dict(
        id=1,
        code="REDEEM1",
        server_id=500,
        channel_id=700,
        inviter_id=900,
        max_age=100,
        max_uses=1,
        uses=0,
        temporary=0,
        created_at=900,
        expires_at=None,
        revoked=0,
    )


def _race(db: _FakeDB) -> tuple[list, list]:
    """Run two concurrent redemptions through the same TOCTOU window."""
    joined: list = []
    errors: list = []
    barrier = threading.Barrier(2, timeout=5)

    def worker(uid: int) -> None:
        mixin = _Mixin(db, _Mgr(), joined)
        barrier.wait()
        try:
            mixin.use_invite(uid, "REDEEM1")
        except BaseException as exc:  # noqa: BLE001 - collected for assertion
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(uid,)) for uid in (1, 2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return joined, errors


# The control proves the fake DB really enforces the atomic guard: with a
# faithful rowcount exactly one of two racers wins.  Without it, a fake DB
# that never guarded at all could make the regression pass vacuously.
def test_control_faithful_rowcount_allows_exactly_one_redemption() -> None:
    db = _FakeDB(_row(), "faithful")
    joined, errors = _race(db)
    assert joined == [(500, 1)] or joined == [(500, 2)]
    assert len(errors) == 1
    assert isinstance(errors[0], InviteMaxUsesError)
    assert db.row["uses"] == 1


@pytest.mark.parametrize("unknown", [None, -1], ids=["none", "minus-one"])
def test_unknown_rowcount_cannot_double_redeem(unknown: Optional[int]) -> None:
    """Before the fix BOTH racers succeed; the loser must be refused."""
    db = _FakeDB(_row(), unknown)
    joined, errors = _race(db)
    assert len(joined) <= 1, f"single-use invite was redeemed twice: {joined}"
    assert len(joined) + len(errors) == 2
    assert all(isinstance(exc, InviteMaxUsesError) for exc in errors)
    # At most one guarded UPDATE may have won; no caller claims without proof.
    assert db.row["uses"] <= 1
