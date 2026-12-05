"""OAuth refresh must re-derive app/owner authority under the rotation txn.

``OAuth2Flow.exchange_code`` re-derives ``_require_app_backing_bot_active``
and ``_require_code_owner_active`` inside its transaction: a disable/lock
committed in the check->write gap must not leave a stale "active" verdict
authorizing a fresh grant. ``OAuth2Flow.refresh_token`` -- the other endpoint
that mints brand-new grants from a long-lived bearer credential -- only
checked the owner BEFORE ``begin_transaction()`` and never checked the
backing bot at all. So a bot disabled (by an older worker that set
``auth_bots.disabled`` without revoking the token row), or an owner locked
in the gap between the pre-check and the consume/mint, still refreshed into
a live grant for a dead app / frozen account.

Scalar assertions only: a mint either happens (token count grows, new grant
id) or is denied (typed error, count unchanged, presented refresh token not
burned).
"""

from typing import Any, cast

import pytest

import src.core.applications.oauth.flows as flows_mod
from src.core.applications.exceptions import InvalidClientError, InvalidGrantError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret
from src.utils.encryption import generate_snowflake_id

pytestmark = [pytest.mark.applications, pytest.mark.security, pytest.mark.unit]

REDIRECT = "https://example.com/callback"
CFG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}


def _setup(app_manager, user, *, with_bot=False, auth_manager=None):
    app = app_manager.create_application(
        owner_id=user.id,
        name=f"L04f refresh gate {generate_snowflake_id() % 10**10}",
        redirect_uris=[REDIRECT],
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    bot = None
    if with_bot:
        bot = auth_manager.create_bot(
            owner_id=user.id,
            username=f"l04f_{generate_snowflake_id() % 10**10}",
            display_name="L04f bot",
        )
        app_manager._db.execute(
            "UPDATE app_applications SET bot_id = ? WHERE id = ?", (bot.id, app.id)
        )
    flow = OAuth2Flow(app_manager._db, CFG)
    code = flow.create_authorization_code(app.id, user.id, REDIRECT, ["identify"])
    token = flow.exchange_code(app.id, secret, cast(Any, code.code), REDIRECT)
    assert token.refresh_token
    return app, secret, bot, flow, token


def _token_count(db: Any, application_id: int) -> int:
    row = db.fetch_one(
        "SELECT COUNT(*) AS n FROM app_oauth_tokens WHERE application_id = ?",
        (application_id,),
    )
    return int(row["n"])


def _revoked(db: Any, token_id: int) -> int:
    row = db.fetch_one(
        "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token_id,)
    )
    assert row is not None
    return int(row["revoked"])


def test_owner_locked_in_check_write_gap_denies_refresh(
    app_manager, test_user
):
    app, secret, _bot, flow, token = _setup(app_manager, test_user)
    db = app_manager._db
    before = _token_count(db, app.id)
    assert _revoked(db, token.id) == 0

    real = flows_mod._require_code_owner_active
    calls = {"n": 0}

    def racing(db_, user_id):
        calls["n"] += 1
        if calls["n"] == 1:
            # Concurrent lock lands AFTER the pre-transaction verdict; the
            # stale "active" answer must not authorize the grant minted below.
            db_.execute(
                "UPDATE auth_users SET account_locked = 1 WHERE id = ?",
                (test_user.id,),
            )
            return None
        return real(db_, user_id)  # authoritative re-read under the held txn

    flows_mod._require_code_owner_active = racing
    try:
        with pytest.raises(InvalidGrantError):
            flow.refresh_token(app.id, secret, cast(Any, token.refresh_token))
    finally:
        flows_mod._require_code_owner_active = real

    assert calls["n"] >= 2, "owner authority was never re-derived before mint"
    assert _token_count(db, app.id) == before, "locked owner minted a fresh grant"
    assert _revoked(db, token.id) == 0, "rejected refresh burned the credential"


def test_disabled_backing_bot_denies_refresh(app_manager, auth_manager, test_user):
    app, secret, bot, flow, token = _setup(
        app_manager, test_user, with_bot=True, auth_manager=auth_manager
    )
    db = app_manager._db

    # Non-vacuity: refresh works while the backing bot is enabled.
    warm = flow.refresh_token(app.id, secret, cast(Any, token.refresh_token))
    assert warm.access_token
    before = _token_count(db, app.id)
    assert _revoked(db, warm.id) == 0

    # Disable the backing bot WITHOUT revoking the token row (an older
    # worker / direct write): refresh must still fail closed on live state.
    db.execute("UPDATE auth_bots SET disabled = 1 WHERE id = ?", (bot.id,))

    with pytest.raises(InvalidClientError):
        flow.refresh_token(app.id, secret, cast(Any, warm.refresh_token))

    assert _token_count(db, app.id) == before, "disabled bot minted a fresh grant"
    assert _revoked(db, warm.id) == 0, "rejected refresh burned the credential"
