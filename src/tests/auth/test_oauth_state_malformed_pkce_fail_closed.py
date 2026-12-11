"""OAuth state PKCE-challenge binding must fail closed on malformed values.

``OAuthStateManager`` binds each flow to its ``pkce_challenge`` the same way
it binds it to its provider and redirect URI (see the malformed-provider and
malformed-redirect-URI tests): the value is stored in a TEXT column and later
returned on the verified ``OAuthState`` for the callback to check the
``code_verifier`` against. But unlike ``provider``/``redirect_uri`` --
hardened in the preceding fixes -- ``pkce_challenge`` was validated nowhere
in the state manager, so direct/internal callers that bypass the HTTP
route's challenge grammar could:

- ``create_state(pkce_challenge="")`` mint a state whose stored challenge is
  empty; the callback then treats the record as carrying no PKCE binding
  (``if state_record.pkce_challenge:``) and skips verifier checking entirely
  -- a silent PKCE downgrade for a flow the caller meant to bind;
- ``create_state(pkce_challenge=12345)`` collapse via SQLite TEXT affinity
  to the stored string ``"12345"``, minting a state bound to a challenge no
  S256 derivation can ever produce;
- ``create_state(pkce_challenge=["..."])`` crash the DB binding
  (``ProgrammingError``) instead of refusing;
- mint states bound to whitespace/control-bearing, short or oversized
  challenges that can never match a derived S256 challenge.

The state manager must accept only ``None`` (no PKCE bound -- legitimate for
non-PKCE providers) or a challenge matching the route's grammar (43-128
unreserved chars), refusing at creation before any INSERT and -- for rows
already stored under a malformed binding -- at verification before
consumption, exactly as it already does for ``provider``/``redirect_uri``.
"""

import pytest

from src.core.auth.oauth.state import OAuthStateManager

pytestmark = pytest.mark.auth

PROVIDER = "google"
REDIRECT = "https://example.com/callback"
VALID_CHALLENGE = "c" * 43

_MALFORMED_CHALLENGES = [
    True,
    12345,
    12345.0,
    b"c" * 43,
    [VALID_CHALLENGE],
    {"challenge": VALID_CHALLENGE},
    "",
    "   ",
    "short",
    "c" * 42,
    "c" * 129,
    " " + VALID_CHALLENGE,
    VALID_CHALLENGE + " ",
    "c" * 21 + " " + "c" * 21,
    VALID_CHALLENGE + "\n",
    VALID_CHALLENGE + "\x00",
    "c" * 42 + "!",
]

# Stored values a pre-fix / corrupt row could carry. ``12345`` collapses to
# the TEXT string ``"12345"`` on write; every entry must deny verification.
_MALFORMED_STORED_CHALLENGES = ["", "   ", "short", 12345, "c" * 129, "c" * 42 + "!"]


def _state_count(db) -> int:
    return db.fetch_one("SELECT COUNT(*) AS c FROM auth_oauth_states")["c"]


@pytest.fixture()
def manager(db):
    return OAuthStateManager(db)


class TestMalformedPkceCreateFailsClosed:
    @pytest.mark.parametrize("bad_challenge", _MALFORMED_CHALLENGES)
    def test_create_state_refuses_malformed_pkce_challenge(
        self, db, manager, bad_challenge
    ):
        before = _state_count(db)

        result = manager.create_state(
            provider=PROVIDER, redirect_uri=REDIRECT, pkce_challenge=bad_challenge
        )

        assert result is None
        assert _state_count(db) == before

    def test_collapsed_pkce_state_cannot_be_minted_as_int(self, db, manager):
        """An int challenge must not mint a state bound to its string form."""
        before = _state_count(db)

        assert (
            manager.create_state(
                provider=PROVIDER, redirect_uri=REDIRECT, pkce_challenge=12345
            )
            is None
        )
        assert _state_count(db) == before


class TestMalformedStoredPkceVerifyFailsClosed:
    @pytest.mark.parametrize("stored_challenge", _MALFORMED_STORED_CHALLENGES)
    def test_verify_state_refuses_malformed_stored_challenge_without_consuming(
        self, db, manager, stored_challenge
    ):
        state = manager.create_state(
            provider=PROVIDER, redirect_uri=REDIRECT, pkce_challenge=VALID_CHALLENGE
        )
        assert state is not None and state.state_token

        # Simulate a row stored before the create-side gate (or by a corrupt
        # writer): the verified record must never carry this binding onward,
        # where an empty challenge would make the callback skip PKCE.
        db.execute(
            "UPDATE auth_oauth_states SET pkce_challenge = ? WHERE id = ?",
            (stored_challenge, state.id),
        )

        ok, record, _err = manager.verify_state(
            state.state_token, PROVIDER, REDIRECT
        )

        assert ok is False
        assert record is None
        row = db.fetch_one(
            "SELECT used FROM auth_oauth_states WHERE id = ?", (state.id,)
        )
        assert row["used"] == 0


def test_valid_pkce_challenge_still_round_trips(manager):
    """Control: a well-formed challenge (and ``None``) still verify."""
    state = manager.create_state(
        provider=PROVIDER, redirect_uri=REDIRECT, pkce_challenge=VALID_CHALLENGE
    )
    assert state is not None and state.state_token

    ok, record, err = manager.verify_state(state.state_token, PROVIDER, REDIRECT)

    assert ok is True
    assert err is None
    assert record is not None
    assert record.pkce_challenge == VALID_CHALLENGE


def test_no_pkce_binding_still_round_trips(manager):
    """Control: ``None`` (non-PKCE provider) remains a legitimate binding."""
    state = manager.create_state(provider=PROVIDER, redirect_uri=REDIRECT)
    assert state is not None and state.state_token

    ok, record, err = manager.verify_state(state.state_token, PROVIDER, REDIRECT)

    assert ok is True
    assert err is None
    assert record is not None
    assert record.pkce_challenge is None
