"""OAuth authorization-code exchange must consume the code atomically with
the new-token write.

``OAuth2Flow.exchange_code`` burns the presented code with
``UPDATE app_oauth_codes SET used = 1`` and then mints a brand-new grant
through ``_create_token`` (an ``INSERT INTO app_oauth_tokens``). SQLite runs
with ``isolation_level=None`` so each ``execute()`` commits immediately. With
the two writes in separate autocommit transactions, a failure in the INSERT
left a burned code and no replacement, so the client could not retry the
exchange. Both writes must be inside one transaction so a failure anywhere
rolls the whole exchange back. Mirrors the refresh-rotation guard.
"""

from typing import Any, cast
from unittest.mock import patch

import pytest

from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret

pytestmark = [pytest.mark.security, pytest.mark.unit]

REDIRECT = "https://example.com/callback"
FLOW_CONFIG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}

_CONSUME = "UPDATE app_oauth_codes SET used = 1"
_MINT = "INSERT INTO app_oauth_tokens"


class _InjectedWriteFailure(RuntimeError):
    """Stands in for a mid-exchange DB error on the new-token write."""


def _setup(app_manager, user):
    app = app_manager.create_application(
        owner_id=user.id,
        name="SEC-Z54 code exchange app",
        redirect_uris=[REDIRECT],
    )
    client_secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    flow = OAuth2Flow(app_manager._db, FLOW_CONFIG)
    return app, client_secret, flow


def _mint_code(flow, app, user):
    return flow.create_authorization_code(
        application_id=app.id,
        user_id=user.id,
        redirect_uri=REDIRECT,
        scopes=["identify"],
    )


def test_code_consume_and_new_token_share_one_transaction(app_manager, test_user):
    app, client_secret, flow = _setup(app_manager, test_user)
    code = _mint_code(flow, app, test_user)
    db = flow._db

    real_execute = db.execute
    writes = []

    def execute(sql, params=()):
        norm = " ".join(sql.split())
        if norm.startswith(_CONSUME) or norm.startswith(_MINT):
            writes.append((norm, bool(db.in_transaction)))
        return real_execute(sql, params)

    with patch.object(db, "execute", execute):
        grant = flow.exchange_code(
            app.id, client_secret, cast(Any, code.code), REDIRECT
        )

    assert grant.id
    consume_writes = [w for w in writes if w[0].startswith(_CONSUME)]
    mint_writes = [w for w in writes if w[0].startswith(_MINT)]
    assert consume_writes and mint_writes, writes
    assert all(in_txn for _sql, in_txn in consume_writes), consume_writes
    assert all(in_txn for _sql, in_txn in mint_writes), mint_writes


def test_new_token_failure_rolls_back_code_consume(app_manager, test_user):
    app, client_secret, flow = _setup(app_manager, test_user)
    code = _mint_code(flow, app, test_user)
    db = flow._db

    real_execute = db.execute
    state = {"armed": True, "fired": []}

    def execute(sql, params=()):
        norm = " ".join(sql.split())
        if state["armed"] and norm.startswith(_MINT):
            state["fired"].append(norm)
            raise _InjectedWriteFailure("injected failure on new-token write")
        return real_execute(sql, params)

    with patch.object(db, "execute", execute):
        with pytest.raises(_InjectedWriteFailure):
            flow.exchange_code(
                app.id, client_secret, cast(Any, code.code), REDIRECT
            )

    state["armed"] = False
    assert state["fired"], "the new-token write was never reached"

    # The code consume must have rolled back: the code is still redeemable.
    row = db.fetch_one(
        "SELECT used FROM app_oauth_codes WHERE id = ?", (code.id,)
    )
    assert row["used"] == 0, "code consume survived a failed new-token write"

    # ...and it can still be exchanged into a grant.
    grant = flow.exchange_code(
        app.id, client_secret, cast(Any, code.code), REDIRECT
    )
    assert grant.id
