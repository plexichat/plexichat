"""Distributed rate-limit helper must fail closed when the shared store is down.

``check_rate_limit`` in :mod:`src.core.database.cache.rate_limit` is the shared,
atomic counter used by every feature limiter that is not on the core ASGI path
(search, user discovery, reports, admin auth, applications, media, ...). Its
counter lives in Valkey when available so a budget is shared across workers.

In production ``PLEXICHAT_REQUIRE_FAIL_CLOSED`` is the hard switch that forbids
silently degrading a limiter. The core storage backends (``ValkeyStorage`` /
``DatabaseStorage``) already honour it: a backend fault or an unavailable store
denies instead of allowing. This helper was the odd one out -- it either fell
back to a per-process dict (budget multiplied by the worker count) or honoured
``fail_open_on_backend_error`` even when the require-fail-closed switch was on.

These tests are non-vacuous: against the unpatched helper the fault case
answers ``(True, 5)`` and the unavailable-store case answers ``(True, 4)``
(a fresh per-process budget, which every worker would duplicate), so the
regression is real rather than a tautological assertion.
"""

from __future__ import annotations

import pytest

from src.core.database.cache import rate_limit as rl


class _ExplodingClient:
    def eval_lua(self, script, keys, args):
        raise rl.ValkeyOperationError("shared limiter store unavailable")


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", raising=False)
    # Keep the diagnostic logs quiet while still exercising the real branches.
    monkeypatch.setattr(rl.logger, "warning", lambda *a, **k: None)
    monkeypatch.setattr(rl.logger, "critical", lambda *a, **k: None)
    monkeypatch.setattr(rl.logger, "debug", lambda *a, **k: None)


def test_backend_error_fails_closed_under_require_fail_closed(monkeypatch):
    """A limiter fault must deny even with the global fail-open opt-in set."""
    monkeypatch.setenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", "1")
    monkeypatch.setattr(rl, "get_client", lambda: _ExplodingClient(), raising=False)
    monkeypatch.setattr(rl, "is_available", lambda: True, raising=False)

    import utils.config as config

    monkeypatch.setattr(
        config,
        "get",
        lambda section, default=None: (
            {"fail_open_on_backend_error": True}
            if section == "rate_limiting"
            else default
        ),
    )

    allowed, remaining = rl.check_rate_limit("search:per_user:4242", 5, 60)
    assert (allowed, remaining) == (False, 0)


def test_unavailable_shared_store_denies_instead_of_per_process_budget(monkeypatch):
    """With no shared store, production must not mint a per-worker budget."""
    monkeypatch.setenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", "1")
    # Model a deployment whose configured Valkey is unreachable.
    monkeypatch.setattr(rl, "get_client", lambda: None, raising=False)
    monkeypatch.setattr(rl, "is_available", lambda: False, raising=False)

    allowed, remaining = rl.check_rate_limit("search:per_user:4242", 5, 60)
    assert (allowed, remaining) == (False, 0)


def test_disabled_shared_limiter_uses_local_fallback_for_fail_closed_key(monkeypatch):
    """A deployment that never configured Valkey keeps its admin budget local.

    Disabled is not an outage: the self-test (and a fresh single-process
    install) has no shared tier by design. Denying there locked the admin out
    of login and password change instead of falling back to the documented
    in-process counter.
    """
    monkeypatch.setattr(rl, "get_client", lambda: None, raising=False)
    monkeypatch.setattr(rl, "is_available", lambda: False, raising=False)

    import utils.config as config

    monkeypatch.setattr(
        config,
        "get",
        lambda section, default=None: (
            {"enabled": False} if section in ("valkey", "redis") else default
        ),
    )
    rl._mem_rate_limits.clear()

    allowed, remaining = rl.check_rate_limit("admin_login_account:42", 5, 900)
    assert (allowed, remaining) == (True, 4)


def test_disabled_shared_limiter_still_denies_under_hard_switch(monkeypatch):
    """The production hard switch still refuses a per-process budget."""
    monkeypatch.setenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", "1")
    monkeypatch.setattr(rl, "get_client", lambda: None, raising=False)
    monkeypatch.setattr(rl, "is_available", lambda: False, raising=False)

    import utils.config as config

    monkeypatch.setattr(
        config,
        "get",
        lambda section, default=None: (
            {"enabled": False} if section in ("valkey", "redis") else default
        ),
    )

    assert rl.check_rate_limit("admin_login_account:42", 5, 900) == (False, 0)


def test_legacy_dev_fallback_still_allows_without_the_switch(monkeypatch):
    """Without the production switch the documented single-instance fallback stays."""
    monkeypatch.setattr(rl, "get_client", lambda: None, raising=False)
    monkeypatch.setattr(rl, "is_available", lambda: False, raising=False)
    rl._mem_rate_limits.clear()

    allowed, remaining = rl.check_rate_limit("dev:per_user:1", 5, 60)
    assert (allowed, remaining) == (True, 4)
