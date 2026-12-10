"""Custom-status expiry: closed preset set, ISO instants, and hard bounds.

The REST route and the gateway handler both accept an optional expiry with a
custom-status update. The value is attacker-controlled, so it must resolve to
a *future* epoch-ms instant no more than 7 days ahead before it is persisted
in the ``pres_exp_custom_status.expires_at`` integer column. These tests pin
that contract at the shared resolver.
"""

from datetime import datetime, timezone

import pytest

from src.core.presence.validation import (
    CUSTOM_STATUS_EXPIRY_PRESETS,
    MAX_CUSTOM_STATUS_EXPIRY_MS,
    resolve_custom_status_expiry,
)
from src.core.security.hardening import HardeningViolation

NOW = 1_800_000_000_000


def _iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat()


def test_none_and_empty_mean_no_expiry():
    assert resolve_custom_status_expiry(None, NOW) is None
    assert resolve_custom_status_expiry("", NOW) is None
    assert resolve_custom_status_expiry("   ", NOW) is None


@pytest.mark.parametrize("token", sorted(CUSTOM_STATUS_EXPIRY_PRESETS))
def test_every_preset_resolves_from_now(token):
    assert resolve_custom_status_expiry(token, NOW) == (
        NOW + CUSTOM_STATUS_EXPIRY_PRESETS[token]
    )


def test_preset_is_case_and_whitespace_insensitive():
    assert resolve_custom_status_expiry(" 1H ", NOW) == NOW + 60 * 60 * 1000


def test_iso_instant_accepted():
    target = NOW + 2 * 60 * 60 * 1000
    assert resolve_custom_status_expiry(_iso(target), NOW) == target


def test_iso_z_suffix_accepted():
    target = NOW + 90 * 60 * 1000
    text = _iso(target).replace("+00:00", "Z")
    assert resolve_custom_status_expiry(text, NOW) == target


def test_naive_iso_is_read_as_utc():
    target = NOW + 30 * 60 * 1000
    naive = datetime.fromtimestamp(target / 1000, tz=timezone.utc).replace(tzinfo=None)
    assert resolve_custom_status_expiry(naive.isoformat(), NOW) == target


def test_exactly_seven_days_is_allowed():
    target = NOW + MAX_CUSTOM_STATUS_EXPIRY_MS
    assert resolve_custom_status_expiry(_iso(target), NOW) == target


def test_past_instant_rejected():
    with pytest.raises(HardeningViolation):
        resolve_custom_status_expiry(_iso(NOW - 1), NOW)
    with pytest.raises(HardeningViolation):
        resolve_custom_status_expiry(_iso(NOW), NOW)


def test_beyond_seven_days_rejected():
    with pytest.raises(HardeningViolation):
        resolve_custom_status_expiry(_iso(NOW + MAX_CUSTOM_STATUS_EXPIRY_MS + 1), NOW)


@pytest.mark.parametrize(
    "bad",
    [
        123,
        1.5,
        True,
        "soon",
        "1w",
        "30",  # bare number is not an ISO instant we accept
        "x" * 65,
        "1h\x00",
        "9999-12-31T23:59:59Z",
    ],
)
def test_invalid_expiry_rejected(bad):
    with pytest.raises(HardeningViolation):
        resolve_custom_status_expiry(bad, NOW)


def test_default_now_is_used_when_omitted():
    target = int(datetime.now(timezone.utc).timestamp() * 1000) + 60 * 60 * 1000
    resolved = resolve_custom_status_expiry(_iso(target))
    assert resolved is not None
    assert abs(resolved - target) < 5_000
    assert resolved > int(datetime.now(timezone.utc).timestamp() * 1000)
