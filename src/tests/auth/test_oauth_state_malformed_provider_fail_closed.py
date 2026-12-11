"""OAuth state provider binding must fail closed on malformed providers.

``OAuthMixin.oauth_login`` already validates its ``(provider, external_id)``
identity at the core lookup, but the OAuth *state* manager -- the other core
boundary that binds a flow to a provider -- validated neither ``provider``
(at creation or verification) nor the type of the looked-up ``state_token``.
Direct/internal callers bypass the HTTP route's provider allow-list, so:

- ``create_state(provider=True)`` / ``provider=1`` binds as TEXT ``"1"``
  (SQLite affinity), minting a real state under a collapsed identity that a
  later ``verify_state(..., provider="1")`` accepts;
- ``create_state(provider=["google"])`` / ``None`` crashes the DB binding
  (``ProgrammingError`` / ``IntegrityError``) instead of refusing;
- ``verify_state(state_token=12345)`` crashes in ``_hash_token``
  (``int`` has no ``encode``) instead of failing closed.

The state manager itself must accept only a bounded opaque-string provider
(mirroring the ``oauth_login`` identity bound) and a string state token,
refusing before any INSERT, lookup consumption, or provider comparison.
"""

import pytest

from src.core.auth.oauth.state import OAuthStateManager

pytestmark = pytest.mark.auth

PROVIDER = "google"
REDIRECT = "https://example.com/callback"

_MALFORMED_PROVIDERS = [
    True,
    1,
    12345,
    12345.0,
    b"google",
    ["google"],
    {"id": "google"},
    None,
    "",
    "   ",
    " google",
    "google ",
    "goo gle",
    "None",
    "TRUE",
    "null",
    "x" * 513,
]

_MALFORMED_STATE_TOKENS = [12345, 12345.0, True, b"token", ["token"], {"id": "token"}]


def _state_count(db) -> int:
    return db.fetch_one("SELECT COUNT(*) AS c FROM auth_oauth_states")["c"]


@pytest.fixture()
def manager(db):
    return OAuthStateManager(db)


class TestMalformedProviderCreateFailsClosed:
    @pytest.mark.parametrize("bad_provider", _MALFORMED_PROVIDERS)
    def test_create_state_refuses_malformed_provider(self, db, manager, bad_provider):
        before = _state_count(db)

        result = manager.create_state(provider=bad_provider, redirect_uri=REDIRECT)

        assert result is None
        assert _state_count(db) == before

    def test_collapsed_provider_state_cannot_be_verified_as_string(
        self, db, manager
    ):
        """``True``/``1`` must not mint a state verifiable as ``"1"``."""
        before = _state_count(db)
        for bad in (True, 1):
            assert manager.create_state(provider=bad, redirect_uri=REDIRECT) is None
        assert _state_count(db) == before


class TestMalformedProviderVerifyFailsClosed:
    @pytest.mark.parametrize("bad_provider", _MALFORMED_PROVIDERS)
    def test_verify_state_refuses_malformed_provider_without_consuming(
        self, manager, bad_provider
    ):
        state = manager.create_state(provider=PROVIDER, redirect_uri=REDIRECT)
        assert state is not None and state.state_token

        ok, record, _err = manager.verify_state(
            state.state_token, bad_provider, REDIRECT
        )

        assert ok is False
        assert record is None
        # The genuine state was not consumed by the malformed attempt.
        ok2, record2, _err2 = manager.verify_state(
            state.state_token, PROVIDER, REDIRECT
        )
        assert ok2 is True
        assert record2 is not None


class TestMalformedStateTokenFailsClosed:
    @pytest.mark.parametrize("bad_token", _MALFORMED_STATE_TOKENS)
    def test_verify_state_refuses_non_string_token(self, manager, bad_token):
        state = manager.create_state(provider=PROVIDER, redirect_uri=REDIRECT)
        assert state is not None and state.state_token

        ok, record, _err = manager.verify_state(bad_token, PROVIDER, REDIRECT)

        assert ok is False
        assert record is None
        # And the real token still verifies exactly once afterwards.
        ok2, record2, _err2 = manager.verify_state(
            state.state_token, PROVIDER, REDIRECT
        )
        assert ok2 is True
        assert record2 is not None


def test_valid_provider_and_token_still_round_trip(manager):
    """Control: the well-formed provider/token pair still verifies."""
    state = manager.create_state(provider=PROVIDER, redirect_uri=REDIRECT)
    assert state is not None and state.state_token

    ok, record, err = manager.verify_state(state.state_token, PROVIDER, REDIRECT)

    assert ok is True
    assert err is None
    assert record is not None
    assert record.provider == PROVIDER
