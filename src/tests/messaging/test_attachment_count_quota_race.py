"""TOCTOU regression for the per-message attachment count quota.

``AttachmentService.add_attachment`` used to run a ``SELECT COUNT(*)`` quota
check and *then* issue a separate bare ``INSERT``. Two concurrent callers could
both read a below-cap count before either committed and both insert, pushing the
message past ``max_attachments_per_message`` - the same quota-bypass class
already fixed for bookmarks, sticker packs, soundboard sounds and custom emoji.

The cap is now enforced by a single atomic guarded INSERT (plus a PostgreSQL
advisory lock). These tests prove the authoritative guard still rejects the
overflow even when the advisory count read is stale (the losing-racer
interleaving), and ratchet the source so the guarded INSERT cannot silently
regress to a bare INSERT.
"""

import ast
from pathlib import Path

import pytest

from src.core.messaging.exceptions import AttachmentLimitError

pytestmark = pytest.mark.unit

_SOURCE = (
    Path(__file__).resolve().parents[2] / "core/messaging/repositories/attachment.py"
)
_COUNT_SQL = "COUNT(*) as cnt FROM msg_attachments WHERE message_id"


def _count(db, message_id):
    return db.fetch_one(
        "SELECT COUNT(*) AS c FROM msg_attachments "
        "WHERE message_id = ? AND deleted = 0",
        (message_id,),
    )["c"]


def test_guarded_insert_enforces_cap_when_advisory_count_is_stale(
    messaging_manager, two_users, monkeypatch
):
    """A stale below-cap attachment count cannot push a message over its cap.

    The old code's only guard was the advisory ``SELECT COUNT(*)``. Simulate the
    losing racer whose read happened before the winning caller committed: the
    count query always returns 0. With the authoritative atomic INSERT guard in
    place, the overflow row is still refused and the cap holds exactly.
    """
    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    msg = messaging_manager.send_message(user1.id, dm.id, "Original")

    svc = messaging_manager._attachment_svc
    limit = 2
    monkeypatch.setitem(svc._config, "max_attachments_per_message", limit)

    for index in range(limit):
        messaging_manager.add_attachment(
            user_id=user1.id,
            message_id=msg.id,
            filename=f"seed_{index}.txt",
            content_type="text/plain",
            size=10,
            url=f"/media/seed_{index}.txt",
        )
    assert _count(svc._db, msg.id) == limit

    # The advisory count read is stale, exactly as for the losing concurrent
    # racer. Only the authoritative guarded INSERT can now reject the row.
    real_fetch_one = svc._db.fetch_one

    def stale_count(sql, params=()):
        if _COUNT_SQL in sql:
            return {"cnt": 0}
        return real_fetch_one(sql, params)

    monkeypatch.setattr(svc._db, "fetch_one", stale_count)

    with pytest.raises(AttachmentLimitError):
        messaging_manager.add_attachment(
            user_id=user1.id,
            message_id=msg.id,
            filename="overflow.txt",
            content_type="text/plain",
            size=10,
            url="/media/overflow.txt",
        )

    assert _count(svc._db, msg.id) == limit


def test_add_attachment_uses_guarded_insert_source_invariant():
    """Ratchet: add_attachment must go through the atomic guarded INSERT.

    A plain ``INSERT ... VALUES`` after a separate COUNT check reopens the
    TOCTOU. Require the module-level guarded ``INSERT ... SELECT ... WHERE
    (SELECT COUNT)`` statement and that the service uses it.
    """
    tree = ast.parse(_SOURCE.read_text(encoding="utf-8"))

    atomic = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "_ATOMIC_ATTACHMENT_INSERT_SQL"
            for t in node.targets
        ):
            atomic = node.value
    assert atomic is not None, "atomic guarded INSERT statement missing"

    sql = ast.literal_eval(atomic)
    upper = sql.upper()
    assert "INSERT INTO MSG_ATTACHMENTS" in upper
    assert "SELECT" in upper
    assert "WHERE" in upper
    assert "COUNT(" in upper, "quota guard subquery missing from INSERT"

    service_tree = ast.parse(
        (
            Path(__file__).resolve().parents[2]
            / "core/messaging/services/attachment.py"
        ).read_text(encoding="utf-8")
    )
    add_fn = next(
        n
        for cls in service_tree.body
        if isinstance(cls, ast.ClassDef)
        for n in cls.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        and n.name == "add_attachment"
    )
    rendered = ast.dump(add_fn)
    assert "create_within_quota" in rendered, "guarded INSERT helper not used"
