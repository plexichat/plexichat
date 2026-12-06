"""OAuth state verification must fail closed on a corrupt/out-of-range expiry.

``OAuthStateManager.verify_state`` compares the stored ``expires_at`` with a raw
``<`` operator. Unlike the email-verification, reset-password, passkey-challenge
and API-token paths -- all of which route the same field through the bounded,
fail-closed ``is_expired``/``parse_expiry_ms`` helpers -- a corrupt stored expiry
is treated as "not yet expired":

  * a huge/out-of-range (post-year-2100) epoch-ms value compares as still live,
    turning a 10-minute login CSRF state into a permanent credential;
  * a non-numeric value raises ``TypeError`` out of ``verify_state`` (a 500)
    instead of denying the callback cleanly.

A valid state is otherwise fully consumable, so these are real grants, not
vacuous rejections. The test corrupts only the stored expiry, minting a real
state through the manager first.
"""

import pytest

from src.core.auth.oauth import OAuthStateManager
from src.core.auth.tokens import MAX_EXPIRY_MS

PROVIDER = "google"
REDIRECT = "https://example.com/callback"


@pytest.mark.parametrize(
    "corrupt_expiry",
    [
        # Well beyond the year-2100 ceiling enforced by parse_expiry_ms: the
        # raw ``< now`` comparison treats this as a still-live state.
        MAX_EXPIRY_MS + 10_000,
        # Non-numeric stored value (partially migrated / corrupt row): the raw
        # comparison raises TypeError and escapes as a 500 instead of denial.
        "not-an-expiry",
    ],
)
def test_out_of_range_expiry_denies_state(db, corrupt_expiry):
    manager = OAuthStateManager(db)
    state = manager.create_state(provider=PROVIDER, redirect_uri=REDIRECT)
    assert state is not None and state.state_token is not None

    db.execute(
        "UPDATE auth_oauth_states SET expires_at = ? WHERE id = ?",
        (corrupt_expiry, state.id),
    )

    valid, record, error = manager.verify_state(
        state.state_token, provider=PROVIDER, redirect_uri=REDIRECT
    )

    assert valid is False
    assert record is None
    assert error == "State token expired"

    # The corrupt state must not have been consumed as a valid login.
    row = db.fetch_one("SELECT used FROM auth_oauth_states WHERE id = ?", (state.id,))
    assert row["used"] == 0
