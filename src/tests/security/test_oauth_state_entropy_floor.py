"""OAuth state and OIDC nonce tokens must carry >=128 bits of CSPRNG entropy.

``OAuthStateManager.create_state`` reads ``state_token_bytes`` and
``nonce_token_bytes`` straight from deployment config and feeds them to
``secrets.token_urlsafe`` with no floor. Defaults are 32 bytes (256 bits), but
a legacy/typo'd ``oauth.state_token_bytes = 4`` silently mints a 32-bit login
CSRF state (and a 32-bit OIDC nonce), which is online-guessable. Every other
configurable credential generator in the tree clamps its byte count up to a
hard floor and fails closed on junk; this one never did.

The tests drive the real manager against the real test DB so they cannot pass
vacuously: before the fix the weak-config case fails, while the default-config
control already passes.
"""

from __future__ import annotations

import base64
import pytest

from src.core.auth.oauth.state import OAuthStateManager

PROVIDER = "google"
REDIRECT = "https://example.com/callback"


def _entropy_bits(token: str) -> int:
    """Recover the CSPRNG byte count encoded by ``secrets.token_urlsafe``."""
    assert token and isinstance(token, str)
    padded = token + "=" * (-len(token) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    return 8 * len(raw)


@pytest.mark.security
@pytest.mark.unit
def test_default_oauth_state_has_256_bit_entropy(db):
    """Control: the shipped default already meets the floor (non-vacuous)."""
    manager = OAuthStateManager(db)
    state = manager.create_state(
        provider=PROVIDER, redirect_uri=REDIRECT, include_nonce=True
    )
    assert state is not None and state.state_token and state.nonce_value
    assert _entropy_bits(state.state_token) >= 128
    assert _entropy_bits(state.nonce_value) >= 128


@pytest.mark.security
@pytest.mark.unit
def test_undersized_config_cannot_weaken_oauth_state_or_nonce(db):
    """A short configured byte count must be clamped up, never honoured."""
    manager = OAuthStateManager(
        db, {"state_token_bytes": 4, "nonce_token_bytes": 4}
    )
    state = manager.create_state(
        provider=PROVIDER, redirect_uri=REDIRECT, include_nonce=True
    )
    assert state is not None and state.state_token and state.nonce_value
    assert _entropy_bits(state.state_token) >= 128, (
        "state token was minted below the 128-bit CSPRNG floor"
    )
    assert _entropy_bits(state.nonce_value) >= 128, (
        "OIDC nonce was minted below the 128-bit CSPRNG floor"
    )
    # CSPRNG, not a constant/derived value: two draws must differ.
    other = manager.create_state(
        provider=PROVIDER, redirect_uri=REDIRECT, include_nonce=True
    )
    assert other is not None
    assert other.state_token != state.state_token
    assert other.nonce_value != state.nonce_value
