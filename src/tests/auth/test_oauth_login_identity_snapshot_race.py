"""OAuth login must not outlive the identity snapshot it was authorised by.

``oauth_login`` resolves the external identity (an existing link, or an
auto-link by the asserted verified address), reads the account state and then
writes. Those reads happen BEFORE the write lock. A concurrent recovery-address
change deletes every external link and revokes every session, so an in-flight
OAuth callback that still holds the pre-change snapshot could otherwise:

* re-plant the auto-link right after the address change deleted it -- a durable
  login credential for the old-inbox attacker the change was meant to evict;
* mint a fresh session after the change's revoke-all -- a live bearer token
  that survives the reclaim;
* skip the 2FA challenge when a sibling request enabled 2FA in the gap, since
  the snapshot still said "disabled" while the enable had already revoked the
  sessions existing at its commit.

The identity binding and 2FA state are re-validated under the write lock and
the session is minted in the same transaction. Each interleaving below lands
the sibling commit immediately AFTER the snapshot row is returned (or, for the
auto-link, immediately before the write-lock section), so no test depends on
thread scheduling or sleeps.
"""

import uuid
from unittest.mock import patch

import pyotp
import pytest

from src.core.auth.models import AuthStatus

pytestmark = pytest.mark.auth


def _register(auth_manager, label):
    suffix = uuid.uuid4().hex[:10]
    email = f"{label}_{suffix}@test.local"
    user = auth_manager.register(
        username=f"{label}_{suffix}", email=email, password="TestPass123!"
    )
    return user, email


def _links(db, user_id):
    return db.fetch_all(
        "SELECT provider, external_id FROM auth_external_accounts WHERE user_id = ?",
        (user_id,),
    )


def _live_sessions(db, user_id):
    return db.fetch_all(
        "SELECT id FROM auth_sessions WHERE user_id = ? AND revoked = 0", (user_id,)
    )


def _after_snapshot(mgr, sql_fragment, action):
    """Run ``action`` immediately after the first matching snapshot read.

    The row has already been returned to the caller, so the action models a
    sibling writer committing inside the check->write window.
    """
    orig_fetch = mgr._db.fetch_one
    fired = {"done": False}

    def hooked_fetch(sql, params=()):
        row = orig_fetch(sql, params)
        if not fired["done"] and sql_fragment in str(sql):
            fired["done"] = True
            action()
        return row

    return fired, patch.object(mgr._db, "fetch_one", side_effect=hooked_fetch)


def test_auto_link_cannot_be_replanted_after_address_change(db, auth_manager):
    victim, old_email = _register(auth_manager, "linkrace")
    new_email = f"new_{uuid.uuid4().hex[:10]}@test.local"
    external_id = f"attacker-sub-{uuid.uuid4().hex[:10]}"
    mgr = auth_manager._get_manager()

    fired, hooked = _after_snapshot(
        mgr,
        "SELECT id FROM auth_users WHERE email_index = ?",
        lambda: auth_manager.update_user(victim.id, email=new_email),
    )
    with hooked:
        result = auth_manager.oauth_login(
            provider="google",
            external_id=external_id,
            email=old_email,
            email_verified=True,
        )

    assert fired["done"], "the race window was never reached"
    assert result.status == AuthStatus.FAILED
    assert _links(db, victim.id) == []


def test_session_cannot_survive_address_change_of_existing_link(db, auth_manager):
    victim, old_email = _register(auth_manager, "sessrace")
    new_email = f"new_{uuid.uuid4().hex[:10]}@test.local"
    external_id = f"attacker-sub-{uuid.uuid4().hex[:10]}"

    first = auth_manager.oauth_login(
        provider="google",
        external_id=external_id,
        email=old_email,
        email_verified=True,
    )
    assert first.status == AuthStatus.SUCCESS
    assert first.user.id == victim.id

    mgr = auth_manager._get_manager()
    orig_get_user = mgr.get_user
    fired = {"done": False}

    def hooked_get_user(uid):
        # The identity and account-state snapshot has been read by now; let
        # the victim's reclaim commit before the session is minted.
        if not fired["done"]:
            fired["done"] = True
            auth_manager.update_user(victim.id, email=new_email)
        return orig_get_user(uid)

    with patch.object(mgr, "get_user", side_effect=hooked_get_user):
        result = auth_manager.oauth_login(
            provider="google",
            external_id=external_id,
            email=old_email,
            email_verified=True,
        )

    assert fired["done"], "the race window was never reached"
    assert result.status == AuthStatus.FAILED
    assert _links(db, victim.id) == []
    assert _live_sessions(db, victim.id) == []


def test_two_factor_enabled_in_window_is_challenged(db, auth_manager):
    victim, email = _register(auth_manager, "totprace")
    setup = auth_manager.setup_2fa(victim.id)
    code = pyotp.TOTP(setup.secret).now()
    mgr = auth_manager._get_manager()

    fired, hooked = _after_snapshot(
        mgr,
        "SELECT totp_enabled, deletion_status, email_verified",
        lambda: auth_manager.confirm_2fa(victim.id, code),
    )
    with hooked:
        result = auth_manager.oauth_login(
            provider="google",
            external_id=f"sub-{uuid.uuid4().hex[:10]}",
            email=email,
            email_verified=True,
        )

    assert fired["done"], "the race window was never reached"
    assert result.status == AuthStatus.TWO_FACTOR_REQUIRED
