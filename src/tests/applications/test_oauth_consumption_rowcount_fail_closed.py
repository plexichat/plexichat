"""OAuth single-winner consumes must fail closed on an unknown rowcount.

Authorization-code exchange and refresh-token rotation each rely on one
conditional UPDATE (``used = 0`` / ``revoked = 0``) whose rowcount is the only
proof that the caller won the single-winner claim. The guard rejected ``None``
and ``0`` but let a driver's ``-1`` through as a win, minting a fresh token
pair from an already-consumed credential. An affirmative integer ``>= 1`` is
now required: ``None``, ``-1`` and ``0`` all deny; only ``1`` proceeds.
"""

import pytest

from src.core.applications.exceptions import InvalidGrantError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret

REDIRECT = "https://client.example.com/oauth/callback"
CONFIG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}
EXCHANGE_MARKER = "UPDATE app_oauth_codes SET used = 1"
REFRESH_MARKER = "UPDATE app_oauth_tokens SET revoked = 1"


class _Cursor:
    """Delegate everything but the reported rowcount to the real cursor."""

    def __init__(self, real, rowcount):
        self._real = real
        self.rowcount = rowcount

    def __getattr__(self, name):
        return getattr(self._real, name)


class _RowcountDB:
    """Override only the single-winner consume write's rowcount."""

    def __init__(self, db, marker, rowcount):
        self._db = db
        self._marker = marker
        self._rowcount = rowcount

    def fetch_one(self, query, params=()):
        return self._db.fetch_one(query, params)

    def execute(self, query, params=(), **kwargs):
        real = self._db.execute(query, params, **kwargs)
        if self._marker in query:
            return _Cursor(real, self._rowcount)
        return real


def _token_count(db, app_id):
    row = db.fetch_one(
        "SELECT COUNT(*) AS n FROM app_oauth_tokens WHERE application_id = ?",
        (app_id,),
    )
    return row["n"]


def _scenario(app_manager, test_user, kind):
    app = app_manager.create_application(
        owner_id=test_user.id,
        name="Rowcount Fail-Closed App",
        redirect_uris=[REDIRECT],
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    real = OAuth2Flow(app_manager._db, CONFIG)

    if kind == "exchange":
        code = real.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )

        def call(flow):
            return flow.exchange_code(app.id, secret, code.code, REDIRECT)

        return app, EXCHANGE_MARKER, call

    code = real.create_authorization_code(
        app.id, test_user.id, REDIRECT, ["identify"]
    )
    issued = real.exchange_code(app.id, secret, code.code, REDIRECT)

    def call(flow):
        return flow.refresh_token(app.id, secret, issued.refresh_token)

    return app, REFRESH_MARKER, call


@pytest.mark.unit
@pytest.mark.parametrize("kind", ["exchange", "refresh"])
@pytest.mark.parametrize(
    "rowcount,expected_error",
    [
        (None, "atomically consumed"),
        (-1, "atomically consumed"),
        (0, "already used"),
        (1, None),
    ],
)
def test_single_winner_consume_rowcount_fail_closed(
    app_manager, test_user, kind, rowcount, expected_error
):
    app, marker, call = _scenario(app_manager, test_user, kind)
    db = app_manager._db
    before = _token_count(db, app.id)

    flow = OAuth2Flow(_RowcountDB(db, marker, rowcount), CONFIG)

    if expected_error is None:
        token = call(flow)
        assert token is not None and token.access_token
        assert _token_count(db, app.id) == before + 1
    else:
        with pytest.raises(InvalidGrantError, match=expected_error):
            call(flow)
        assert _token_count(db, app.id) == before, (
            "no token may be minted when the single-winner claim is unproven"
        )
