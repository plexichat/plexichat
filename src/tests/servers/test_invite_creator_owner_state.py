"""An admin lock / deletion freeze of an invite's creator must retire the code.

An invite code is a bearer credential minted by its ``inviter_id``.  Core
``use_invite`` validated only the invite row (``revoked`` / ``expires_at`` /
``max_uses``) and never re-read the creator's authoritative ``auth_users``
state.  The admin status-toggle writes ``account_locked = 1`` straight into
``auth_users`` and the deletion-freeze writes ``deletion_status = 'frozen'``;
neither touches ``srv_invites``.  A code minted while the creator was active
therefore kept granting membership on every worker after the creator was
disabled or frozen -- unlike bot tokens, gateway tickets and webhook tokens,
whose owner state is re-checked on every use.

The fix gates redemption on the creator's live account state and revokes the
invite row on the transition so every reader (``get_invite`` / ``get_invites``
/ ``use_invite``) fails closed durably.  Raising ``InviteNotFoundError`` keeps
the answer indistinguishable from an unknown / revoked code (no oracle).

Non-vacuity: each test first proves the invite belongs to the creator, the
row is live, the creator is genuinely active, and the joiner is a real user
who could otherwise redeem the code -- so the post-transition denial cannot
pass for an unrelated reason.  A committed-tree pin ratchets the source fix
so a stale staged copy cannot silently revert it.
"""

from __future__ import annotations

import ast
import hashlib
import subprocess
import uuid
from pathlib import Path

import pytest

from src.core.servers.exceptions import InviteNotFoundError

pytestmark = [pytest.mark.servers, pytest.mark.security]

_REPO_ROOT = Path(__file__).resolve().parents[3]


# --------------------------------------------------------------------------- #
# Behaviour: the creator's live account state gates redemption.
# --------------------------------------------------------------------------- #


def _make_invite(modules, user_pool):
    """Create a server + channel + invite minted by a real, active creator."""
    servers = modules.servers
    creator = user_pool.get_user()
    joiner = user_pool.get_user()

    unique_id = uuid.uuid4().hex[:8]
    server = servers.create_server(
        owner_id=creator.id, name=f"Owner State {unique_id}", description="test"
    )
    channel = servers.get_channels(creator.id, server.id)[0]
    invite = servers.create_invite(user_id=creator.id, channel_id=channel.id)
    return servers, creator, joiner, invite


def _assert_live_invite_by_active_creator(db, creator, invite) -> None:
    """Non-vacuity: the row is live, owned by creator, who is really active."""
    row = db.fetch_one(
        "SELECT inviter_id, revoked FROM srv_invites WHERE code = ?",
        (hashlib.sha256(invite.code.encode("utf-8")).hexdigest(),),
    )
    assert row is not None
    assert int(row["inviter_id"]) == int(creator.id)
    assert not row["revoked"]
    owner = db.fetch_one(
        "SELECT account_locked, deletion_status FROM auth_users WHERE id = ?",
        (creator.id,),
    )
    assert owner is not None
    assert not owner["account_locked"]
    assert str(owner["deletion_status"] or "active").lower() in ("active", "none", "")


def test_locked_creator_invite_denied_and_revoked(modules, user_pool, db) -> None:
    servers, creator, joiner, invite = _make_invite(modules, user_pool)
    _assert_live_invite_by_active_creator(db, creator, invite)

    # A sibling worker / admin disables the creator exactly as the status
    # toggle does: account_locked = 1, with no srv_invites row changed.
    db.execute("UPDATE auth_users SET account_locked = 1 WHERE id = ?", (creator.id,))

    with pytest.raises(InviteNotFoundError):
        servers.use_invite(joiner.id, invite.code)

    # The invite is durably revoked: every other reader fails closed too.
    row = db.fetch_one(
        "SELECT revoked FROM srv_invites WHERE code = ?",
        (hashlib.sha256(invite.code.encode("utf-8")).hexdigest(),),
    )
    assert row is not None and row["revoked"]
    assert servers.get_invite(invite.code) is None
    # The failed redemption must not have consumed a use.
    row = db.fetch_one(
        "SELECT uses FROM srv_invites WHERE code = ?",
        (hashlib.sha256(invite.code.encode("utf-8")).hexdigest(),),
    )
    assert row is not None and row["uses"] == 0


def test_frozen_creator_invite_denied(modules, user_pool, db) -> None:
    servers, creator, joiner, invite = _make_invite(modules, user_pool)
    _assert_live_invite_by_active_creator(db, creator, invite)

    # Deletion freeze writes deletion_status, never touching srv_invites.
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?", (creator.id,)
    )
    with pytest.raises(InviteNotFoundError):
        servers.use_invite(joiner.id, invite.code)


def test_missing_creator_row_denies_fail_closed(modules, user_pool, db) -> None:
    servers, creator, joiner, invite = _make_invite(modules, user_pool)
    _assert_live_invite_by_active_creator(db, creator, invite)

    # A dangling creator (deleted user row) must never grant membership.
    db.execute("DELETE FROM auth_users WHERE id = ?", (creator.id,))
    with pytest.raises(InviteNotFoundError):
        servers.use_invite(joiner.id, invite.code)


# --------------------------------------------------------------------------- #
# Pin: the fix must be present in the committed tree, not just the index.
# --------------------------------------------------------------------------- #

_TARGET = "src/core/servers/handlers/members/invites.py"
_HELPER = "verify_invite_creator_active"
_METHOD = "use_invite"
_DENY = "_deny"
FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=_REPO_ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )


def _committed(commit: str, path: str) -> str:
    proc = _git("show", f"{commit}:{path}")
    assert proc.returncode == 0, (
        f"cannot read committed blob {commit}:{path}: {proc.stderr.strip()}"
    )
    return proc.stdout


@pytest.fixture(scope="module")
def commit_sha() -> str:
    proc = _git("rev-parse", "HEAD")
    assert proc.returncode == 0, f"cannot resolve HEAD: {proc.stderr.strip()}"
    sha = proc.stdout.strip()
    assert sha, "git rev-parse HEAD returned an empty revision"
    return sha


def _find_func(tree: ast.AST, name: str):
    for node in tree.body:
        if isinstance(node, FUNC_TYPES) and node.name == name:
            return node
        if isinstance(node, ast.ClassDef):
            for child in node.body:
                if isinstance(child, FUNC_TYPES) and child.name == name:
                    return child
    return None


def _body_no_doc(node):
    """Function body with the leading docstring dropped (tokens there lie)."""
    body = list(node.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    return body


def _calls_named(node, name: str) -> list:
    return [
        n
        for n in ast.walk(node)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == name
    ]


def _has_call(body, name: str) -> bool:
    return any(_calls_named(stmt, name) for stmt in body)


def _body_has_test(body, predicate) -> bool:
    for stmt in body:
        if (
            isinstance(stmt, ast.If)
            and predicate(stmt.test)
            and _has_call(stmt.body, _DENY)
        ):
            return True
    return False


def _mentions(node, name: str) -> bool:
    return any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(node))


def _evaluate(source: str) -> tuple[bool, str]:
    """Structurally verify the committed owner-state gate (docstrings ignored)."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return False, f"committed invites module does not parse: {exc}"

    helper = _find_func(tree, _HELPER)
    if helper is None:
        return False, f"module-level {_HELPER}() is missing"
    body = _body_no_doc(helper)

    # 1. Authoritative owner-state read from auth_users (not the invite row).
    authoritative = False
    for call in ast.walk(helper):
        if not (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "fetch_one"
        ):
            continue
        sql = " ".join(
            str(a.value)
            for a in call.args
            if isinstance(a, ast.Constant) and isinstance(a.value, str)
        )
        if (
            "auth_users WHERE" in sql
            and "account_locked" in sql
            and "deletion_status" in sql
        ):
            authoritative = True
    if not authoritative:
        return False, f"{_HELPER}() lacks the authoritative auth_users state read"

    # 2. Fail closed on a DB error, a missing owner, a locked owner and a
    #    non-active deletion status -- each path must call the deny helper.
    fault_handlers = [
        n
        for n in ast.walk(helper)
        if isinstance(n, ast.ExceptHandler)
        and isinstance(n.type, ast.Name)
        and n.type.id == "Exception"
    ]
    if not any(_has_call(h.body, _DENY) for h in fault_handlers):
        return False, f"{_HELPER}() does not fail closed on a DB error"
    if not _body_has_test(
        body,
        lambda t: (
            isinstance(t, ast.UnaryOp)
            and isinstance(t.op, ast.Not)
            and _mentions(t, "owner")
        ),
    ):
        return False, f"{_HELPER}() does not deny a missing owner"
    if not _body_has_test(body, lambda t: _mentions(t, "locked")):
        return False, f"{_HELPER}() does not deny a locked owner"
    if not _body_has_test(
        body,
        lambda t: (
            _mentions(t, "deletion_status")
            and "not in" in (ast.get_source_segment(source, t) or "")
        ),
    ):
        return False, f"{_HELPER}() does not deny a deleted/frozen owner"

    # 3. Revoke on the transition so every reader fails closed durably.
    revoked = False
    for call in ast.walk(helper):
        if not (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "execute"
        ):
            continue
        sql = " ".join(
            str(a.value)
            for a in call.args
            if isinstance(a, ast.Constant) and isinstance(a.value, str)
        )
        if "UPDATE srv_invites" in sql and "revoked = 1" in sql:
            revoked = True
    if not revoked:
        return False, f"{_HELPER}() does not revoke the invite on transition"

    # 4. The deny helper raises the uniform, non-oracle denial.
    deny_fn = _find_func(helper, _DENY)
    if deny_fn is None or not any(isinstance(n, ast.Raise) for n in ast.walk(deny_fn)):
        return False, f"{_HELPER}() deny path does not raise"
    if not any(
        isinstance(n, ast.Raise) and _mentions(n.exc, "InviteNotFoundError")
        for n in ast.walk(deny_fn)
    ):
        return False, f"{_HELPER}() does not raise InviteNotFoundError"

    # 5. Redemption actually consults the helper after loading the row.
    use_fn = _find_func(tree, _METHOD)
    if use_fn is None:
        return False, f"{_METHOD}() is missing"
    if not _calls_named(use_fn, _HELPER):
        return False, f"{_METHOD}() does not call {_HELPER}()"
    return True, "ok"


def test_committed_tree_has_creator_owner_state_gate(commit_sha) -> None:
    ok, detail = _evaluate(_committed(commit_sha, _TARGET))
    assert ok, detail


def test_pin_is_non_vacuous(commit_sha) -> None:
    """Dropping any critical element of the fix must be detected."""
    source = _committed(commit_sha, _TARGET)
    assert _evaluate(source)[0]

    mutations = (
        (
            "auth_users -> other table",
            lambda s: s.replace("auth_users WHERE", "auth_users_x WHERE"),
        ),
        ("no locked check", lambda s: s.replace("if bool(locked):", "if False:")),
        (
            "no deletion-status check",
            lambda s: s.replace('not in ("active", "none", "")', "in ()"),
        ),
        (
            "no revoke-on-transition",
            lambda s: s.replace("SET revoked = 1", "SET revoked = 0"),
        ),
        (
            "no fail-closed on DB error",
            lambda s: s.replace(
                'Invite creator state lookup failed for {inviter_id}: {exc}")\n        _deny()',
                'Invite creator state lookup failed for {inviter_id}: {exc}")',
            ),
        ),
        (
            "redemption skips check",
            lambda s: s.replace(
                f"        {_HELPER}(self.db, invite.inviter_id, code)",
                "        # check removed",
            ),
        ),
    )
    for label, mutate in mutations:
        ok, _ = _evaluate(mutate(source))
        assert not ok, f"pin accepted mutation: {label}"
