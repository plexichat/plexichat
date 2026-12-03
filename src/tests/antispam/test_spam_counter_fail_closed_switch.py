"""DM-spam counters must not mint a per-process budget under the hard switch.

``AtomicWindowCounter`` has three tiers: a shared Valkey counter, a shared
windowed SQL counter, then a bounded process-local dict. The last tier is the
only per-worker one; reaching it multiplies the rate/duplicate budget by the
worker count under ``--scale backend=N``. The deployment-wide
``PLEXICHAT_REQUIRE_FAIL_CLOSED`` switch forbids that silent degrade, just as
it does for the core rate-limit backends and the shared ``check_rate_limit``
helper. With both shared tiers unreachable, a limiter fault must DENY.
"""

from __future__ import annotations

import pytest

import src.core.antispam.detector as detector_mod
from src.core.antispam.detector import AtomicWindowCounter

pytestmark = pytest.mark.integration

T0 = 1_000_000_000.0


class _DeadDB:
    """Handle whose every statement fails (shared SQL tier unreachable)."""

    def execute(self, *args, **kwargs):
        raise RuntimeError("db down")

    def fetch_one(self, *args, **kwargs):
        raise RuntimeError("db down")

    def fetch_all(self, *args, **kwargs):
        raise RuntimeError("db down")


@pytest.fixture(autouse=True)
def _shared_tiers_down(monkeypatch):
    monkeypatch.setattr(detector_mod, "get_client", lambda: None)
    monkeypatch.delenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", raising=False)
    detector_mod.reset_local_windows()
    yield
    detector_mod.reset_local_windows()


def _counter() -> AtomicWindowCounter:
    c = AtomicWindowCounter()
    c.configure(_DeadDB())
    return c


def test_legacy_local_fallback_preserved_without_switch() -> None:
    """Control: single-instance deployments keep the pre-existing local tier."""
    c = _counter()
    assert c.record_and_count("k", T0, 60, 2) is True
    assert c.record_and_count("k", T0, 60, 2) is True
    assert c.record_and_count("k", T0, 60, 2) is False  # local budget now spent


def test_shared_tier_loss_denies_under_require_fail_closed(monkeypatch) -> None:
    monkeypatch.setenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", "1")
    c = _counter()
    # A limit of 100 makes the legacy local fallback plainly allow these. The
    # hard switch must deny every one instead of granting each worker its own
    # fresh 100-message budget.
    for _ in range(5):
        assert c.record_and_count("k", T0, 60, 100) is False
    # No per-process budget may be minted at all under the hard switch.
    assert detector_mod._LOCAL_WINDOWS == {}
