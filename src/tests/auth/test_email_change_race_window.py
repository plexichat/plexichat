"""Race-window regressions around an e-mail (recovery address) change.

``update_user`` decides whether an address actually changed from a snapshot
read taken BEFORE its transaction acquires the write lock. Three sibling
actions can interleave with that window:

1. **Another address change.** Two requests both read address A; one commits
   A -> B and the other, still holding the A snapshot, commits A -> C. The
   later commit silently overwrote the address the first one just installed
   -- an attacker whose in-flight request survives the victim's reclaim wins
   the final state. The authoritative UPDATE now re-states the expected blind
   index (compare-and-set), so exactly one change wins and the stale loser
   fails closed.
2. **A password reset mailed to the old address.** The reset token row stores
   only a user id, so redemption cannot re-derive the address it was mailed
   to. ``update_user`` retires every outstanding reset token in the same
   transaction as the address write; a reset that validates before that
   commit can no longer claim the token afterwards.
3. **A single-session revoke.** Revocation is monotonic (``revoked = 1``),
   so a revoke landing inside or around the change's revoke-all can never
   resurrect a session.

The interleavings are forced through DB hooks rather than left to thread
scheduling, so the tests cannot pass vacuously on a loaded worker.
"""

import re
import uuid
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import TokenInvalidError, UserExistsError
from src.utils import encryption

_TOKEN_RE = re.compile(r"Token \(fallback\):\s*(\S+)")


def _register(auth_manager, label):
    unique = uuid.uuid4().hex[:8]
    username = f"{label}_{unique}"
    email = f"{username}@test.local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(username, email, "TestPass123!")
    return user, email


def _login(auth_manager, username):
    with patch.object(encryption, "verify_password", return_value=True):
        return auth_manager.login(username, "TestPass123!").token


def _email_index(mgr, email):
    return mgr.crypto.blind_index(email, "user_email")


def test_stale_email_change_cannot_overwrite_committed_change(db, auth_manager):
    """The request that read A before B committed must not win with A -> C."""
    mgr = auth_manager._get_manager()
    user, _ = _register(auth_manager, "racechange")
    legit_email = f"legit_{uuid.uuid4().hex[:8]}@test.local"
    attacker_email = f"attacker_{uuid.uuid4().hex[:8]}@test.local"

    orig_begin = mgr._db.begin_transaction
    fired = {"done": False}

    def hooked_begin():
        # The second request already read the old address before this point.
        # Let the legitimate change commit first, then let the stale request
        # begin its own transaction.
        if not fired["done"]:
            fired["done"] = True
            auth_manager.update_user(user.id, email=legit_email)
        return orig_begin()

    with patch.object(mgr._db, "begin_transaction", side_effect=hooked_begin):
        with pytest.raises(UserExistsError):
            auth_manager.update_user(user.id, email=attacker_email)

    assert fired["done"], "the race window was never reached"
    row = db.fetch_one("SELECT email_index FROM auth_users WHERE id = ?", (user.id,))
    assert row["email_index"] == _email_index(mgr, legit_email)


def test_email_change_address_cas_is_load_bearing(db, auth_manager):
    """Must-fail-before: without the CAS the stale change overwrites the winner."""
    mgr = auth_manager._get_manager()
    user, _ = _register(auth_manager, "raceguard")
    legit_email = f"legit_{uuid.uuid4().hex[:8]}@test.local"
    attacker_email = f"attacker_{uuid.uuid4().hex[:8]}@test.local"

    orig_begin = mgr._db.begin_transaction
    orig_execute = mgr._db.execute
    fired = {"done": False}

    def unguarded_execute(sql, params=None, *args, **kwargs):
        s = " ".join(str(sql).split())
        if "WHERE id = ? AND email_index = ?" in s:
            # Neutralise only the compare-and-set, keeping every other write.
            sql = str(sql).replace(" AND email_index = ?", "")
            params = tuple(params)[:-1]
        return orig_execute(sql, params, *args, **kwargs)

    def hooked_begin():
        if not fired["done"]:
            fired["done"] = True
            auth_manager.update_user(user.id, email=legit_email)
        return orig_begin()

    with (
        patch.object(mgr._db, "execute", side_effect=unguarded_execute),
        patch.object(mgr._db, "begin_transaction", side_effect=hooked_begin),
    ):
        auth_manager.update_user(user.id, email=attacker_email)

    assert fired["done"]
    row = db.fetch_one("SELECT email_index FROM auth_users WHERE id = ?", (user.id,))
    assert row["email_index"] == _email_index(mgr, attacker_email), (
        "removing the CAS should expose the lost update this regression pins"
    )


def test_password_reset_claim_after_email_change_fails_closed(
    db, auth_manager, email_sender
):
    """A reset validated before the switch must not claim its token after it."""
    mgr = auth_manager._get_manager()
    mgr.email_sender = email_sender
    user, old_email = _register(auth_manager, "racerxeset")
    assert mgr.request_password_reset(old_email) is True
    body = email_sender.send.call_args[0][2]
    token = _TOKEN_RE.search(body).group(1)
    token_id = int(token.split(".")[1])
    old_hash = db.fetch_one(
        "SELECT password_hash FROM auth_users WHERE id = ?", (user.id,)
    )["password_hash"]
    new_email = f"moved_{uuid.uuid4().hex[:8]}@test.local"

    orig_ts = mgr._get_timestamp
    calls = {"n": 0}

    def hooked_ts():
        calls["n"] += 1
        if calls["n"] == 2:
            # The address change commits between the token validity read and
            # the single-use claim.
            auth_manager.update_user(user.id, email=new_email)
        return orig_ts()

    with patch.object(mgr, "_get_timestamp", side_effect=hooked_ts):
        with pytest.raises(TokenInvalidError):
            mgr.reset_password(token, "Brand!NewPass2026")

    assert calls["n"] >= 2
    assert (
        db.fetch_one("SELECT password_hash FROM auth_users WHERE id = ?", (user.id,))[
            "password_hash"
        ]
        == old_hash
    ), "the reset rewrote the password after the address moved"
    assert (
        int(
            db.fetch_one(
                "SELECT used FROM auth_email_tokens WHERE id = ?", (token_id,)
            )["used"]
        )
        == 1
    )


def test_session_revoke_concurrent_with_email_change_leaves_no_live_session(
    db, auth_manager
):
    """A single-session revoke inside the transition must not resurrect one."""
    mgr = auth_manager._get_manager()
    user, _ = _register(auth_manager, "racerevoke")
    tokens = [_login(auth_manager, user.username) for _ in range(2)]
    session_ids = [int(t.split(".", 1)[0]) for t in tokens]
    for token in tokens:
        assert auth_manager.verify_token(token).valid is True

    orig_execute = mgr._db.execute
    fired = {"done": False}

    def hooked_execute(sql, params=None, *args, **kwargs):
        result = orig_execute(sql, params, *args, **kwargs)
        s = " ".join(str(sql).split())
        if (
            not fired["done"]
            and s.startswith("UPDATE auth_sessions SET revoked = 1")
            and "WHERE user_id = ?" in s
        ):
            fired["done"] = True
            # A concurrent revoke of one session lands mid-transition.
            auth_manager.revoke_session(user.id, session_ids[0])
        return result

    with patch.object(mgr._db, "execute", side_effect=hooked_execute):
        auth_manager.update_user(
            user.id, email=f"moved_{uuid.uuid4().hex[:8]}@test.local"
        )

    assert fired["done"], "the race window was never reached"
    rows = db.fetch_all(
        "SELECT id, revoked FROM auth_sessions WHERE id IN (?, ?)",
        tuple(session_ids),
    )
    assert rows and all(int(r["revoked"]) == 1 for r in rows)
    for token in tokens:
        with pytest.raises(TokenInvalidError):
            auth_manager.verify_token(token)
