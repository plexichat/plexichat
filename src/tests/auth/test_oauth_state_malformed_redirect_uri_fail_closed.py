"""OAuth state redirect-URI binding must fail closed on malformed values.

``OAuthStateManager`` binds each flow to its ``redirect_uri`` the same way it
binds it to its provider (see test_oauth_state_malformed_provider_fail_closed):
the value is stored in a ``TEXT NOT NULL`` column and later compared for exact
equality in ``verify_state``. But unlike ``provider`` -- hardened in the
preceding fix -- ``redirect_uri`` was validated nowhere in the state manager,
so direct/internal callers that bypass the HTTP route's allow-list could:

- ``create_state(redirect_uri=None)`` crash the INSERT (NOT NULL violation)
  instead of refusing;
- ``create_state(redirect_uri=["https://..."])`` crash the DB binding
  (``ProgrammingError``) instead of refusing;
- ``create_state(redirect_uri=12345)`` collapse via SQLite TEXT affinity to
  the stored string ``"12345"``, minting a real state that a later
  ``verify_state(..., redirect_uri="12345")`` accepts;
- ``create_state(redirect_uri="")`` mint a state bound to no callback at all.

The state manager itself must accept only a bounded, whitespace/control-free
string redirect URI (mirroring the 2048-char redirect bound used elsewhere in
the OAuth surface), refusing at creation before any INSERT and at verification
before lookup/consumption -- exactly as it already does for ``provider``.
"""

import pytest

from src.core.auth.oauth.state import OAuthStateManager

pytestmark = pytest.mark.auth

PROVIDER = "google"
REDIRECT = "https://example.com/callback"

_MALFORMED_REDIRECTS = [
    None,
    True,
    12345,
    12345.0,
    b"https://example.com/callback",
    ["https://example.com/callback"],
    {"uri": "https://example.com/callback"},
    "",
    "   ",
    " https://example.com/callback",
    "https://example.com/callback ",
    "https://example.com/call back",
    "https://example.com/callback\n",
    "https://example.com/callback\x00",
    "https://example.com/" + "a" * 2048,
]


def _state_count(db) -> int:
    return db.fetch_one("SELECT COUNT(*) AS c FROM auth_oauth_states")["c"]


@pytest.fixture()
def manager(db):
    return OAuthStateManager(db)


class TestMalformedRedirectUriCreateFailsClosed:
    @pytest.mark.parametrize("bad_redirect", _MALFORMED_REDIRECTS)
    def test_create_state_refuses_malformed_redirect_uri(
        self, db, manager, bad_redirect
    ):
        before = _state_count(db)

        result = manager.create_state(provider=PROVIDER, redirect_uri=bad_redirect)

        assert result is None
        assert _state_count(db) == before

    def test_collapsed_redirect_state_cannot_be_verified_as_string(
        self, db, manager
    ):
        """An int redirect must not mint a state verifiable as its string form."""
        before = _state_count(db)

        assert manager.create_state(provider=PROVIDER, redirect_uri=12345) is None
        assert _state_count(db) == before


class TestMalformedRedirectUriVerifyFailsClosed:
    @pytest.mark.parametrize("bad_redirect", _MALFORMED_REDIRECTS)
    def test_verify_state_refuses_malformed_redirect_without_consuming(
        self, manager, bad_redirect
    ):
        state = manager.create_state(provider=PROVIDER, redirect_uri=REDIRECT)
        assert state is not None and state.state_token

        ok, record, _err = manager.verify_state(
            state.state_token, PROVIDER, bad_redirect
        )

        assert ok is False
        assert record is None
        # The genuine state was not consumed by the malformed attempt.
        ok2, record2, _err2 = manager.verify_state(
            state.state_token, PROVIDER, REDIRECT
        )
        assert ok2 is True
        assert record2 is not None


def test_valid_redirect_uri_still_round_trips(manager):
    """Control: the well-formed redirect/token pair still verifies."""
    state = manager.create_state(provider=PROVIDER, redirect_uri=REDIRECT)
    assert state is not None and state.state_token

    ok, record, err = manager.verify_state(state.state_token, PROVIDER, REDIRECT)

    assert ok is True
    assert err is None
    assert record is not None
    assert record.redirect_uri == REDIRECT
