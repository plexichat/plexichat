"""Ordering regressions for the two credential-transition write gaps.

1. ``verify_email`` used to autocommit the token consume and the
   ``email_verified`` flip as two separate statements. An address change landing
   between them left the NEW address verified with a token minted for the OLD
   one. The consume and the guarded verified write now share one transaction,
   and the write is bound to the address blind index read inside it.
2. ``update_user`` used to retire tokens, revoke sessions, invalidate trusted
   devices and delete OAuth links BEFORE the uniqueness-enforcing UPDATE. A
   UNIQUE collision (409) therefore destroyed the losing caller's credentials.
   The side effects now run after the authoritative write, in the same
   transaction, so a collision rolls them back.

The interleaving is forced deterministically with a DB hook rather than left to
thread scheduling, so these tests cannot pass vacuously on a loaded worker.
"""

import time
import uuid
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import UserExistsError
from src.core.auth.tokens import parse_token
from src.utils import encryption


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


def _issue_token(auth_manager, email_sender, user, email):
    mgr = auth_manager._get_manager()
    mgr.email_sender = email_sender
    email_sender.send.reset_mock()
    assert mgr._send_verification_email(user.id, email)
    body = email_sender.send.call_args[0][2]
    return body.split("Verification Token: ")[1].strip()


class _Cursor:
    def __init__(self, rowcount=1):
        self.rowcount = rowcount

    def close(self):
        pass


# ---------------------------------------------------------------------------
# Gap 1: token consumption -> verified write ordering
# ---------------------------------------------------------------------------


def test_address_change_between_consume_and_verified_write_is_rejected(
    db, auth_manager, email_sender
):
    """A token minted for A must not verify an address switched to B mid-flow."""
    mgr = auth_manager._get_manager()
    user, old_email = _register(auth_manager, "ordrace")
    token = _issue_token(auth_manager, email_sender, user, old_email)
    db.execute("UPDATE auth_users SET email_verified = 0 WHERE id = ?", (user.id,))
    tid = parse_token(token)["id"]
    new_email = f"moved_{uuid.uuid4().hex[:8]}@test.local"

    orig_execute = mgr._db.execute
    fired = {"done": False}

    def hooked_execute(query, params=None, *args, **kwargs):
        sql = " ".join(str(query).split())
        result = orig_execute(query, params, *args, **kwargs)
        # Fire exactly once: after the authoritative token consume has landed,
        # but before the verified write. The old code committed the consume, so
        # the interleaved address change slipped in between the two writes.
        if (
            not fired["done"]
            and "UPDATE auth_email_tokens SET used = 1" in sql
            and "WHERE id = ?" in sql
        ):
            fired["done"] = True
            auth_manager.update_user(user.id, email=new_email)
        return result

    with patch.object(mgr._db, "execute", side_effect=hooked_execute):
        assert auth_manager.verify_email(token) is False

    assert fired["done"], "the race window was never reached"
    assert (
        db.fetch_one("SELECT email_verified FROM auth_users WHERE id = ?", (user.id,))[
            "email_verified"
        ]
        == 0
    ), "the new address was verified with a token minted for the old one"
    # The guarded UPDATE failed, so the whole transition (including the
    # interleaved address change) rolled back: the token is still live.
    assert (
        db.fetch_one("SELECT used FROM auth_email_tokens WHERE id = ?", (tid,))["used"]
        == 0
    )


def test_verification_address_guard_is_load_bearing(db, auth_manager, email_sender):
    """Must-fail-before: with the blind-index guard removed, B *is* verified.

    Pairs with the interleaving test above: it observes exactly the vulnerable
    state that test would have seen had the guard been absent.
    """
    mgr = auth_manager._get_manager()
    user, old_email = _register(auth_manager, "ordguard")
    token = _issue_token(auth_manager, email_sender, user, old_email)
    db.execute("UPDATE auth_users SET email_verified = 0 WHERE id = ?", (user.id,))
    new_email = f"moved_{uuid.uuid4().hex[:8]}@test.local"

    orig_execute = mgr._db.execute
    fired = {"done": False}

    def vulnerable_execute(query, params=None, *args, **kwargs):
        sql = " ".join(str(query).split())
        if (
            "UPDATE auth_users SET email_verified = 1" in sql
            and "email_index = ?" in sql
        ):
            # Neutralise the binding: verify whichever address is on file.
            return orig_execute(
                "UPDATE auth_users SET email_verified = 1 WHERE id = ?",
                (params[0],),
            )
        result = orig_execute(query, params, *args, **kwargs)
        if (
            not fired["done"]
            and "UPDATE auth_email_tokens SET used = 1" in sql
            and "WHERE id = ?" in sql
        ):
            fired["done"] = True
            auth_manager.update_user(user.id, email=new_email)
        return result

    with patch.object(mgr._db, "execute", side_effect=vulnerable_execute):
        assert auth_manager.verify_email(token) is True

    assert fired["done"]
    assert (
        db.fetch_one("SELECT email_verified FROM auth_users WHERE id = ?", (user.id,))[
            "email_verified"
        ]
        == 1
    ), "neutralising the address guard should expose the vulnerable state"


# ---------------------------------------------------------------------------
# Gap 2: collision must not destroy the losing caller's credentials
# ---------------------------------------------------------------------------


def test_email_collision_rolls_back_credential_transition(
    db, auth_manager, email_sender
):
    """A losing UNIQUE caller keeps its sessions, tokens and OAuth links."""
    mgr = auth_manager._get_manager()
    mgr.email_sender = email_sender
    victim, victim_email = _register(auth_manager, "ordvictim")
    other, other_email = _register(auth_manager, "ordother")

    # Live session, live verification token and an OAuth link for the victim.
    session_token = _login(auth_manager, victim.username)
    assert auth_manager.verify_token(session_token).valid is True
    old_token = _issue_token(auth_manager, email_sender, victim, victim_email)
    db.execute("UPDATE auth_users SET email_verified = 0 WHERE id = ?", (victim.id,))
    oauth_id = int(uuid.uuid4().hex[:15], 16) or 1
    db.execute(
        "INSERT INTO auth_external_accounts "
        "(id, user_id, provider, external_id, created_at) VALUES (?, ?, ?, ?, ?)",
        (oauth_id, victim.id, "google", f"gid-{victim.id}", int(time.time() * 1000)),
    )

    # other_email is already taken: the authoritative UPDATE must fail.
    with pytest.raises(UserExistsError):
        auth_manager.update_user(victim.id, email=other_email)

    assert (
        db.fetch_one(
            "SELECT COUNT(*) AS c FROM auth_external_accounts WHERE user_id = ?",
            (victim.id,),
        )["c"]
        == 1
    ), "a losing caller's OAuth link was deleted"
    assert (
        db.fetch_one(
            "SELECT used FROM auth_email_tokens WHERE id = ?",
            (parse_token(old_token)["id"],),
        )["used"]
        == 0
    ), "a losing caller's token was retired"
    assert (
        db.fetch_one(
            "SELECT email_verified FROM auth_users WHERE id = ?", (victim.id,)
        )["email_verified"]
        == 0
    ), "a losing caller's verification state changed"
    assert auth_manager.verify_token(session_token).valid is True
