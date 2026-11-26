"""2FA disable must commit the secret-state write and credential revokes atomically.

SQLite runs with ``isolation_level=None``: each ``execute()`` commits on its
own. ``disable_2fa`` used to consume OAuth authorization codes/grants and
invalidate trusted devices as separate autocommit writes, then clear the TOTP
secret/hash state in another autocommit write. A failure (or crash) between
them left a half-transition: the secret was cleared while a bearer grant minted
under the second factor still authenticated, or the grants were dead while 2FA
was still enabled. These tests fail the old implementation and pass only when
the whole transition shares one transaction.
"""

import uuid
from typing import Any, cast
from unittest.mock import patch

import pyotp
import pytest

from src.core.applications.exceptions import TokenRevokedError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret
from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]

REDIRECT = "https://client.example.test/oauth/callback"
SECRET_WRITE = (
    "UPDATE auth_users SET totp_enabled = 0, totp_secret_encrypted = NULL, "
    "backup_codes_hash = NULL"
)


def _flow(db: Any) -> OAuth2Flow:
    return OAuth2Flow(
        db,
        {
            "code_expiry_seconds": 600,
            "token_expiry_seconds": 604800,
            "refresh_enabled": True,
        },
    )


class _InjectedFailure(RuntimeError):
    """Stands in for a mid-sequence DB error on the secret-state write."""


def _setup(db: Any, auth_manager: Any, app_manager: Any, label: str) -> Any:
    """Register, enable 2FA, and mint credentials under the second factor."""
    username = f"{label}_{uuid.uuid4().hex[:8]}"
    fingerprint = f"fp_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username, f"{username}@example.com", "TestPass123!"
        )
    with patch.object(encryption, "verify_password", return_value=True):
        auth_manager.login(
            username, "TestPass123!", device_info={"fingerprint": fingerprint}
        )
    setup = auth_manager.setup_2fa(user.id)
    totp = pyotp.TOTP(setup.secret)
    assert auth_manager.confirm_2fa(user.id, totp.now()) is True
    assert auth_manager.trust_device(user.id, fingerprint) is True

    app = app_manager.create_application(
        owner_id=user.id, name="2FA atomic App", redirect_uris=[REDIRECT]
    )
    secret, secret_hash = generate_client_secret()
    db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    flow = _flow(db)
    code = flow.create_authorization_code(app.id, user.id, REDIRECT, ["identify"])
    token = flow.exchange_code(
        app.id, secret, cast(Any, code.code), REDIRECT
    ).access_token
    stale = flow.create_authorization_code(app.id, user.id, REDIRECT, ["identify"])

    # Non-vacuity: every credential is live before the transition.
    assert flow.verify_access_token(token), "grant was never valid"
    assert auth_manager.is_trusted_device(user.id, fingerprint) is True
    row = db.fetch_one("SELECT used FROM app_oauth_codes WHERE id = ?", (stale.id,))
    assert row and int(row["used"]) == 0
    return {
        "uid": user.id,
        "totp": totp,
        "fingerprint": fingerprint,
        "flow": flow,
        "token": token,
        "stale": stale,
    }


def _revoked_grants(db: Any, uid: int) -> int:
    row = db.fetch_one(
        "SELECT COUNT(*) AS n FROM app_oauth_tokens "
        "WHERE user_id = ? AND revoked = 1",
        (uid,),
    )
    return int(row["n"])


def test_secret_write_failure_rolls_back_all_credential_revokes(
    db, auth_manager, app_manager, monkeypatch
):
    ctx = _setup(db, auth_manager, app_manager, "atomic_fail")
    uid = ctx["uid"]
    real_execute = db.execute
    state = {"armed": True, "fired": []}

    def execute(sql, params=()):
        if state["armed"] and SECRET_WRITE in " ".join(sql.split()):
            state["fired"].append(sql)
            raise _InjectedFailure("injected failure on secret-state write")
        return real_execute(sql, params)

    monkeypatch.setattr(db, "execute", execute)
    with (
        patch.object(encryption, "verify_password", return_value=True),
        pytest.raises(_InjectedFailure),
    ):
        auth_manager.disable_2fa(uid, "TestPass123!", ctx["totp"].now())

    state["armed"] = False
    assert state["fired"], "injection point was never reached"

    # The secret write rolled back with every preceding revoke: 2FA is still
    # on and the grant/device/code are still live. The old autocommit code
    # left them revoked/consumed while the secret write never committed.
    assert auth_manager.get_2fa_status(uid).enabled is True
    assert _revoked_grants(db, uid) == 0, "a grant revoke survived the rollback"
    assert auth_manager.is_trusted_device(uid, ctx["fingerprint"]) is True
    row = db.fetch_one(
        "SELECT used FROM app_oauth_codes WHERE id = ?", (ctx["stale"].id,)
    )
    assert row and int(row["used"]) == 0, "a code revoke survived the rollback"


def test_control_successful_disable_commits_secret_write_and_revokes(
    db, auth_manager, app_manager
):
    ctx = _setup(db, auth_manager, app_manager, "atomic_ok")
    uid = ctx["uid"]

    with patch.object(encryption, "verify_password", return_value=True):
        assert auth_manager.disable_2fa(uid, "TestPass123!", ctx["totp"].now()) is True

    assert auth_manager.get_2fa_status(uid).enabled is False
    assert _revoked_grants(db, uid) >= 1
    assert auth_manager.is_trusted_device(uid, ctx["fingerprint"]) is False
    row = db.fetch_one(
        "SELECT used FROM app_oauth_codes WHERE id = ?", (ctx["stale"].id,)
    )
    assert row and int(row["used"]) == 1
