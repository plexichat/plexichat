"""Application rate limiter must honour the hard production fail-closed switch.

``check_rate_limit`` in :mod:`src.core.applications.manager.ratelimit` hosts its
token bucket in the shared rate-limit storage (Valkey / a shared database in
production) so a budget is enforced across workers. Two paths silently dropped
that shared state even when ``PLEXICHAT_REQUIRE_FAIL_CLOSED`` -- the deployment-
wide switch that forbids degrading a limiter -- was set:

* ``_shared_ratelimit_storage()`` created a fresh in-process ``MemoryStorage``
  when the shared module was not initialised, and
* an exception obtaining the shared store fell back to
  ``_legacy_check_rate_limit`` backed by the per-instance ``self._rate_limits``
  dict.

Either path gives every worker its own full budget under ``--scale backend=N``,
multiplying the configured limit by the worker count. The core storage backends,
the shared ``check_rate_limit`` helper and the push/2FA guards already treat the
switch as hard; this limiter was the odd one out.

These tests are non-vacuous: against the unpatched helper the fault cases return
``True`` (the request is allowed) instead of raising ``RateLimitError``.
"""

from __future__ import annotations

import pytest

from src.core.applications.exceptions import RateLimitError


@pytest.fixture(autouse=True)
def _clean_switch(monkeypatch):
    monkeypatch.delenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", raising=False)


@pytest.mark.applications
def test_shared_store_unavailable_denies_under_require_fail_closed(
    app_manager, monkeypatch
):
    """A shared-store outage must deny, not mint a per-worker budget."""
    monkeypatch.setenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", "1")

    def _down():
        raise RuntimeError("valkey unreachable")

    monkeypatch.setattr(app_manager, "_shared_ratelimit_storage", _down)

    # Pre-fix: _down() is caught and _legacy_check_rate_limit() returns True on
    # the first call, so nothing is raised and this assertion fails.
    with pytest.raises(RateLimitError):
        app_manager.check_rate_limit(987654321)


@pytest.mark.applications
def test_no_per_process_store_created_under_require_fail_closed(
    app_manager, monkeypatch
):
    """An uninitialised shared store must not auto-create local MemoryStorage."""
    monkeypatch.setenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", "1")

    import src.core.ratelimit as ratelimit

    monkeypatch.setattr(ratelimit, "is_setup", lambda: False)

    def _forbidden_setup(**kwargs):
        raise AssertionError("must not auto-create per-process MemoryStorage")

    monkeypatch.setattr(ratelimit, "setup", _forbidden_setup)

    with pytest.raises(RateLimitError):
        app_manager.check_rate_limit(987654322)


@pytest.mark.applications
def test_legacy_dev_fallback_still_allowed_without_switch(app_manager, monkeypatch):
    """Without the production switch the documented single-instance fallback stays."""

    def _down():
        raise RuntimeError("no shared store configured")

    monkeypatch.setattr(app_manager, "_shared_ratelimit_storage", _down)
    app_manager._rate_limits.clear()

    assert app_manager.check_rate_limit(987654323) is True
