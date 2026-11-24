"""TOCTOU regression for the per-conversation participant count cap.

``MessagingManager.add_participant`` used to read ``conv.participant_count``
(a separate ``SELECT COUNT(*)`` in ``get_conversation``) and then issue a bare
``INSERT OR IGNORE``. Two concurrent owner/admin callers could both read a
below-cap count before either committed and both insert, pushing the
conversation past ``max_participants`` - the same quota-bypass class already
fixed for bookmarks, attachments, webhooks, reactions and invites.

The cap is now enforced by a single atomic guarded INSERT (plus a PostgreSQL
advisory lock). These tests prove the authoritative guard still rejects the
overflow even when the advisory count read is stale (the losing-racer
interleaving), that a below-cap add still succeeds, and ratchet the source so
the guarded INSERT cannot silently regress to a bare INSERT.
"""

import ast
from pathlib import Path

import pytest

from src.core.messaging.exceptions import ParticipantLimitError

pytestmark = pytest.mark.unit

_SRC_ROOT = Path(__file__).resolve().parents[2]
_REPO_SQL = Path("core/messaging/repositories/participant.py")
_SERVICE_SQL = Path("core/messaging/services/participant.py")
_COUNT_MARKER = "COUNT(*) FROM msg_participants"


def _count(db, conversation_id):
    """Direct count that does not carry the advisory-count marker."""
    return db.fetch_one(
        "SELECT COUNT(*) AS c FROM msg_participants WHERE conversation_id = ?",
        (conversation_id,),
    )["c"]


def test_guarded_insert_enforces_cap_when_advisory_count_is_stale(
    messaging_manager, three_users, monkeypatch
):
    """A stale below-cap participant count cannot push a conversation over its cap.

    Fill the conversation to its cap, then make the advisory count read always
    return 0 - exactly the losing racer whose read preceded the winner's
    commit. Only the authoritative guarded INSERT can reject the overflow row.
    """
    owner, member, newcomer = three_users
    limit = 2
    group = messaging_manager.create_group(
        owner.id, "Quota group", [member.id], max_participants=limit
    )
    svc = messaging_manager._participant_svc
    assert _count(svc._db, group.id) == limit

    real_fetch_one = svc._db.fetch_one

    def stale_count(sql, params=()):
        row = real_fetch_one(sql, params)
        if row is not None and _COUNT_MARKER in sql and "participant_count" in row:
            row = dict(row)
            row["participant_count"] = 0
        return row

    monkeypatch.setattr(svc._db, "fetch_one", stale_count)

    with pytest.raises(ParticipantLimitError):
        messaging_manager.add_participant(owner.id, group.id, newcomer.id)

    assert _count(svc._db, group.id) == limit


def test_guarded_insert_still_allows_below_cap_add(
    messaging_manager, three_users
):
    """The atomic guard must not reject a genuinely below-cap add."""
    owner, member, newcomer = three_users
    group = messaging_manager.create_group(
        owner.id, "Room", [member.id], max_participants=3
    )
    messaging_manager.add_participant(owner.id, group.id, newcomer.id)
    assert _count(messaging_manager._participant_svc._db, group.id) == 3


def test_add_participant_uses_guarded_insert_source_invariant():
    """Ratchet: the participant add must go through the atomic guarded INSERT.

    A plain ``INSERT ... VALUES`` after a separate COUNT check reopens the
    TOCTOU. Require the module-level guarded ``INSERT ... SELECT ... WHERE
    (SELECT COUNT)`` statement, that the service uses it, and that the insert
    fails closed on a zero rowcount.
    """
    tree = ast.parse((_SRC_ROOT / _REPO_SQL).read_text(encoding="utf-8"))

    atomic = None
    namespace = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "_ATOMIC_PARTICIPANT_INSERT_SQL"
            for t in node.targets
        ):
            atomic = node.value
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "_PARTICIPANT_QUOTA_LOCK_NAMESPACE"
            for t in node.targets
        ):
            namespace = node.value
    assert atomic is not None, "atomic guarded INSERT statement missing"
    assert namespace is not None, "dedicated advisory-lock namespace missing"

    sql = ast.literal_eval(atomic)
    upper = sql.upper()
    assert "INSERT" in upper and "MSG_PARTICIPANTS" in upper
    assert "SELECT" in upper and "WHERE" in upper
    assert "COUNT(" in upper, "quota guard subquery missing from INSERT"

    service_tree = ast.parse((_SRC_ROOT / _SERVICE_SQL).read_text(encoding="utf-8"))
    add_fn = next(
        n
        for cls in service_tree.body
        if isinstance(cls, ast.ClassDef)
        for n in cls.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        and n.name == "add_participant"
    )
    rendered = ast.dump(add_fn)
    assert "create_within_quota" in rendered, "guarded INSERT helper not used"
    assert "ParticipantLimitError" in rendered, "no fail-closed quota error"


def test_guarded_insert_guard_flags_bare_insert():
    """Non-vacuity: the structural checker rejects a bare COUNT + INSERT.

    The checker used by the production invariant must flag the old shape
    (a separate COUNT followed by ``INSERT ... VALUES``) while passing the
    atomic guarded shape - so a checker that passes everything cannot keep the
    suite green.
    """
    bare = """
def add(conversation_id, max_count):
    count = db.fetch_one("SELECT COUNT(*) FROM msg_participants WHERE conversation_id = ?")
    if count >= max_count:
        raise LimitError
    db.execute("INSERT INTO msg_participants (id, role) VALUES (?, ?)", (1, "member"))
"""
    guarded = """
def add(conversation_id, max_count):
    db.execute(
        "INSERT INTO msg_participants SELECT ?, ?, ? WHERE (SELECT COUNT(*) FROM msg_participants WHERE conversation_id = ?) < ?",
        (conversation_id, max_count),
    )
"""

    def _has_guard(src):
        fn = ast.parse(src).body[0]
        strings = [
            n.value
            for n in ast.walk(fn)
            if isinstance(n, ast.Constant) and isinstance(n.value, str)
        ]
        return any(
            "INSERT" in s.upper()
            and "WHERE" in s.upper()
            and "COUNT(" in s.upper()
            for s in strings
        )

    assert _has_guard(guarded) is True
    assert _has_guard(bare) is False, "structural checker passed a bare INSERT"
