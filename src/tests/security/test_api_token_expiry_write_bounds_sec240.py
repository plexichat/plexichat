"""SEC-240: write-time bounds on caller-supplied API-token expiry.

The admin create/update API-token handlers used to persist ``body.expires_at``
verbatim. Sibling handlers clamp their caller-supplied time values, so these
endpoints now reject out-of-range epoch-millisecond expiries with a clean 400
instead of storing a decades-long credential or a zero/negative value.
"""

import time

import pytest
from fastapi import HTTPException

from src.core.security.expiry_bounds import (
    TOKEN_EXPIRY_MAX_MS,
    TOKEN_EXPIRY_MIN_MS,
    validate_token_expiry,
)


def test_none_is_preserved_as_no_expiry():
    assert validate_token_expiry(None) is None


def test_boundary_minimum_is_accepted():
    assert validate_token_expiry(TOKEN_EXPIRY_MIN_MS) == TOKEN_EXPIRY_MIN_MS


def test_boundary_maximum_is_accepted():
    assert validate_token_expiry(TOKEN_EXPIRY_MAX_MS) == TOKEN_EXPIRY_MAX_MS


def test_typical_future_expiry_is_accepted():
    value = int(time.time() * 1000) + 600_000
    assert validate_token_expiry(value) == value


@pytest.mark.parametrize(
    "abuse",
    [
        0,                                  # zero sweeps the minimum bound
        -1,                                 # negative sweeps the minimum bound
        -86_400_000,                        # large negative
        TOKEN_EXPIRY_MAX_MS + 1,            # one past the maximum
        TOKEN_EXPIRY_MAX_MS + 86_400_000,   # far-future day past the maximum
        10**18,                             # absurd far-future value
    ],
)
def test_out_of_range_expiry_is_rejected_with_400(abuse):
    with pytest.raises(HTTPException) as exc_info:
        validate_token_expiry(abuse)
    assert exc_info.value.status_code == 400
