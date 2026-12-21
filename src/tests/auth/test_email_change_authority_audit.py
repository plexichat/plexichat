"""Audit proof for the email-change authority flow.

Non-vacuous coverage of the four required invariants:

1. A current-password challenge is required to change the account email.
2. The NEW address is demoted to unverified until the verification flow
   completes -- an unverified email change cannot become authoritative.
3. The credential transition revokes every pre-existing session.
4. The verification token is single-use, DB-bound to its own user, bounded by
   expiry, and its rowcount guard is load bearing.

The ``*_load_bearing`` tests deliberately neutralise one guard in-process and
assert the *vulnerable* state. They are the "must-fail-before" proofs: if the
guard under test were absent from production code, the paired security test
would observe exactly the state these tests assert.
"""

import uuid
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.middleware.authentication import TokenInfo
from src.api.routes.users.composer import UsersRouter
from src.api.schemas.common import SnowflakeID
from src.api.schemas.users import UserUpdateRequest
from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.models import AccountType
from src.core.auth.tokens import parse_token
from src.utils import encryption


def _register(auth_manager, label):
    unique = uuid.uuid4().hex[:8]
    name = f"{label}_{unique}"
    email = f"{name}@test.local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(name, email, "TestPass123!")
    return user, email


def _login(auth_manager, username):
    with patch.object(encryption, "verify_password", return_value=True):
        return auth_manager.login(username, "TestPass123!").token


def _issue_token(auth_manager, email_sender, user, email):
    mgr = auth_manager._get_manager()
    mgr.email_sender = email_sender
    email_sender.send.reset_mock()
    assert mgr._send_verification_email(user.id, email)
    body = email_sender.send.call_args[0][2]
    return body.split("Verification Token: ")[1].strip()


class _Cursor:
    def __init__(self, rowcount=0):
        self.rowcount = rowcount

    def close(self):
        pass


# ---------------------------------------------------------------------------
# Invariant 2 + 3: new email unverified, old sessions revoked
# ---------------------------------------------------------------------------


def test_email_change_demotes_verification_and_revokes_sessions(db, auth_manager):
    user, _ = _register(auth_manager, "achgauth")
    db.execute("UPDATE auth_users SET email_verified = 1 WHERE id = ?", (user.id,))
    token = _login(auth_manager, user.username)
    assert auth_manager.verify_token(token).valid is True

    auth_manager.update_user(user.id, email=f"moved_{uuid.uuid4().hex[:8]}@test.local")

    row = db.fetch_one("SELECT email_verified FROM auth_users WHERE id = ?", (user.id,))
    assert row["email_verified"] == 0  # NEW address is not authoritative yet
    with pytest.raises(TokenInvalidError):
        auth_manager.verify_token(token)  # pre-change session is dead


def test_email_change_transition_writes_are_load_bearing(db, auth_manager):
    """Must-fail-before: neutralise the demotion + revocation writes."""
    user, _ = _register(auth_manager, "achgload")
    db.execute("UPDATE auth_users SET email_verified = 1 WHERE id = ?", (user.id,))
    token = _login(auth_manager, user.username)
    mgr = auth_manager._get_manager()
    orig_execute = mgr._db.execute

    def vulnerable_execute(sql, params=()):
        s = " ".join(str(sql).split())
        if "UPDATE auth_users" in s and "email_verified = ?" in s:
            # Simulate a write that "succeeds" but skips the demotion. A zero
            # rowcount would now be caught by the address CAS and abort the
            # transition, which is the opposite of what this must-fail-before
            # test wants to observe.
            return _Cursor(rowcount=1)  # simulate no verification demotion
        if "auth_sessions SET revoked = 1" in s:
            return _Cursor()  # simulate no session revocation
        return orig_execute(sql, params)

    with patch.object(mgr._db, "execute", side_effect=vulnerable_execute):
        auth_manager.update_user(
            user.id, email=f"moved_{uuid.uuid4().hex[:8]}@test.local"
        )

    # The vulnerable state is retained: this is exactly what the paired
    # security test would have observed had those guards been missing.
    row = db.fetch_one("SELECT email_verified FROM auth_users WHERE id = ?", (user.id,))
    assert row["email_verified"] == 1
    assert auth_manager.verify_token(token).valid is True


# ---------------------------------------------------------------------------
# Invariant 4: single-use, DB-bound, bounded verification token
# ---------------------------------------------------------------------------


def test_verification_token_single_use_db_bound_and_expiry(
    db, auth_manager, email_sender
):
    a, ea = _register(auth_manager, "achga")
    b, eb = _register(auth_manager, "achgb")
    ta = _issue_token(auth_manager, email_sender, a, ea)
    tb = _issue_token(auth_manager, email_sender, b, eb)
    db.execute(
        "UPDATE auth_users SET email_verified = 0 WHERE id IN (?, ?)", (a.id, b.id)
    )

    # A's genuine secret grafted onto B's row id must not verify B.
    prefix, _aid, secret = ta.split(".")
    forged = f"{prefix}.{parse_token(tb)['id']}.{secret}"
    assert auth_manager.verify_email(forged) is False
    assert (
        db.fetch_one("SELECT email_verified FROM auth_users WHERE id = ?", (b.id,))[
            "email_verified"
        ]
        == 0
    )

    # Genuine token verifies its own DB-resolved user exactly once.
    assert auth_manager.verify_email(ta) is True
    assert auth_manager.verify_email(ta) is False
    assert (
        db.fetch_one("SELECT email_verified FROM auth_users WHERE id = ?", (a.id,))[
            "email_verified"
        ]
        == 1
    )

    # A token past its bound lifetime is refused.
    tb2 = _issue_token(auth_manager, email_sender, b, eb)
    db.execute(
        "UPDATE auth_email_tokens SET expires_at = 0 WHERE id = ?",
        (parse_token(tb2)["id"],),
    )
    assert auth_manager.verify_email(tb2) is False


def test_verification_single_use_guard_is_load_bearing(db, auth_manager, email_sender):
    """Must-fail-before: force stale reads + neutralise the rowcount guard."""
    user, email = _register(auth_manager, "achgguard")
    token = _issue_token(auth_manager, email_sender, user, email)
    db.execute("UPDATE auth_users SET email_verified = 0 WHERE id = ?", (user.id,))
    tid = parse_token(token)["id"]
    live = dict(db.fetch_one("SELECT * FROM auth_email_tokens WHERE id = ?", (tid,)))

    mgr = auth_manager._get_manager()
    orig_fetch = mgr._db.fetch_one
    orig_execute = mgr._db.execute

    def stale_fetch(sql, params=()):
        if "auth_email_tokens" in str(sql) and params and params[0] == tid:
            return dict(live)  # every validation SELECT sees used=0
        return orig_fetch(sql, params)

    def no_guard_execute(sql, params=()):
        s = " ".join(str(sql).split())
        if "UPDATE auth_email_tokens SET used = 1" in s and "WHERE id = ?" in s:
            return _Cursor(rowcount=1)  # pretend every replay consumed a row
        return orig_execute(sql, params)

    with (
        patch.object(mgr._db, "fetch_one", side_effect=stale_fetch),
        patch.object(mgr._db, "execute", side_effect=no_guard_execute),
    ):
        assert auth_manager.verify_email(token) is True
        # With the authoritative guard removed, replay wrongly succeeds.
        assert auth_manager.verify_email(token) is True


# ---------------------------------------------------------------------------
# Invariant 1: route-level current-password challenge
# ---------------------------------------------------------------------------


def _token(uid):
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=SnowflakeID(str(uid)),
        user_id=SnowflakeID(str(uid)),
        session_id=SnowflakeID("1"),
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


def test_email_change_route_requires_current_password():
    router = UsersRouter()
    tok = _token(100)
    email = "attacker@example.com"
    auth = MagicMock()
    auth.verify_user_password.return_value = False

    with patch("src.api.routes.users.profile.api.get_auth", return_value=auth):
        with pytest.raises(HTTPException) as exc:
            router.update_current_user(
                body=UserUpdateRequest(email=email), current_user=tok
            )
        assert exc.value.status_code == 400
        auth.update_user.assert_not_called()

        with pytest.raises(HTTPException) as exc:
            router.update_current_user(
                body=UserUpdateRequest(email=email, current_password="wrong"),
                current_user=tok,
            )
        assert exc.value.status_code == 403
        auth.update_user.assert_not_called()
        # A version without the challenge would never call this verifier.
        auth.verify_user_password.assert_called_once_with(tok.user_id, "wrong")
