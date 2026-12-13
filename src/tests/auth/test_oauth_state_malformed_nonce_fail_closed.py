"""OAuth state nonce-hash binding must fail closed on malformed values.

``OAuthStateManager`` binds an OIDC flow to its nonce exactly as it binds
it to its provider, redirect URI and PKCE challenge (see the
malformed-provider / malformed-redirect-URI / malformed-PKCE tests): the
SHA-256 hash is stored in a TEXT column and later returned on the verified
``OAuthState`` for the callback to re-hash the ID-token ``nonce`` claim
against. Unlike those fields, ``nonce_hash`` was validated nowhere:

- a stored empty hash was returned on the verified record, where the
  callback's ``if stored_nonce_hash or legacy_nonce_raw:`` gate is falsy
  and the whole nonce check is skipped -- a silent nonce downgrade for a
  flow the caller bound with ``include_nonce=True``;
- ``verify_nonce`` / ``verify_oauth_nonce`` treated every falsy stored
  value (``""``, ``0``, ``False``, ``[]``) as "no nonce bound" and returned
  True;
- a non-string stored hash collapsed via SQLite TEXT affinity onto its
  string form, and a whitespace/short/oversized/non-hex value could never
  match a re-hashed presented nonce.

``create_state`` only ever mints ``_hash_token`` output (64 lowercase hex
chars), so verification must accept only ``None`` (no nonce bound --
legitimate for non-OIDC providers) or that exact digest shape, refusing a
malformed stored row at ``verify_state`` before consumption, exactly as
it already does for ``pkce_challenge``.
"""

import pytest

from src.core.auth.oauth.state import OAuthStateManager, verify_oauth_nonce

pytestmark = pytest.mark.auth

PROVIDER = "google"
REDIRECT = "https://example.com/callback"

_MALFORMED_STORED_HASHES = [
    "",
    "   ",
    "short",
    12345,
    "a" * 63,
    "a" * 65,
    "g" * 64,
    "A" * 64,
    " " + "a" * 64,
    "a" * 64 + "\n",
]

_MALFORMED_PRESENTED_HASHES = [
    "",
    0,
    False,
    [],
    12345,
    b"a" * 64,
    "short",
    "g" * 64,
]


@pytest.fixture()
def manager(db):
    return OAuthStateManager(db)


class TestMalformedStoredNonceVerifyFailsClosed:
    @pytest.mark.parametrize("stored_hash", _MALFORMED_STORED_HASHES)
    def test_verify_state_refuses_malformed_stored_nonce_without_consuming(
        self, db, manager, stored_hash
    ):
        state = manager.create_state(
            provider=PROVIDER, redirect_uri=REDIRECT, include_nonce=True
        )
        assert state is not None and state.state_token and state.nonce

        # Simulate a row stored before this gate (or by a corrupt writer):
        # the verified record must never carry this binding onward, where
        # an empty hash would make the callback skip the nonce check.
        db.execute(
            "UPDATE auth_oauth_states SET nonce_hash = ? WHERE id = ?",
            (stored_hash, state.id),
        )

        ok, record, _err = manager.verify_state(state.state_token, PROVIDER, REDIRECT)

        assert ok is False
        assert record is None
        row = db.fetch_one(
            "SELECT used FROM auth_oauth_states WHERE id = ?", (state.id,)
        )
        assert row["used"] == 0


class TestVerifyNonceMalformedStoredHashFailsClosed:
    @pytest.mark.parametrize("stored_hash", _MALFORMED_PRESENTED_HASHES)
    def test_verify_nonce_denies_malformed_stored_hash(self, manager, stored_hash):
        assert manager.verify_nonce(stored_hash, "presented-nonce") is False
        # Even a presented value whose hash would textually collide with
        # the collapsed malformed form must not pass.
        assert manager.verify_nonce(stored_hash, "") is False
        assert manager.verify_nonce(stored_hash, None) is False

    @pytest.mark.parametrize("stored_hash", _MALFORMED_PRESENTED_HASHES)
    def test_verify_oauth_nonce_denies_malformed_stored_hash(self, stored_hash):
        assert verify_oauth_nonce(stored_hash, "presented-nonce") is False


def test_valid_nonce_still_round_trips(manager):
    """Control: a well-formed nonce-bound state still verifies."""
    state = manager.create_state(
        provider=PROVIDER, redirect_uri=REDIRECT, include_nonce=True
    )
    assert state is not None and state.state_token and state.nonce_value

    ok, record, err = manager.verify_state(state.state_token, PROVIDER, REDIRECT)

    assert ok is True
    assert err is None
    assert record is not None
    assert record.nonce == state.nonce
    assert manager.verify_nonce(record.nonce, state.nonce_value) is True
    assert verify_oauth_nonce(record.nonce, state.nonce_value) is True


def test_no_nonce_binding_still_round_trips(manager):
    """Control: ``None`` (non-OIDC provider) remains a legitimate binding."""
    state = manager.create_state(provider=PROVIDER, redirect_uri=REDIRECT)
    assert state is not None and state.state_token

    ok, record, err = manager.verify_state(state.state_token, PROVIDER, REDIRECT)

    assert ok is True
    assert err is None
    assert record is not None
    assert record.nonce is None
    assert manager.verify_nonce(None, None) is True
    assert verify_oauth_nonce(None, None) is True
