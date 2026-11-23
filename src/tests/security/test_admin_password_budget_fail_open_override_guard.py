"""Admin password guess budget must stay fail-closed under the fail-open override.

``check_rate_limit`` honours the operator-wide
``rate_limiting.fail_open_on_backend_error`` escape hatch: on a limiter backend
fault it returns ``(True, limit)`` instead of denying. The account-scoped admin
password budget (``admin_login_account:<admin id>``) is a bearer-credential
guard -- it is the ONLY bound on admin password guessing when an attacker
rotates source IPs (the per-IP ``admin_login:`` bucket is fresh each time).
``_check_admin_password_budget`` even documents that "Raised limiter faults
deny the attempt instead of reopening unlimited guessing", but a Valkey fault
does not raise through ``check_rate_limit`` for an unregistered namespace: it
hands back an allowance. One config line plus a Valkey outage therefore lifts
the account budget with no code change to the admin login route (which carries
no per-route ``@rate_limit`` either).

These tests first prove the corridor is real (fault + override grants an
ordinary key), then prove the admin password key denies that same fault, and
pin the namespace registration to the committed tree so a stale staged copy
cannot silently revert it.

Run with: pytest -n 0 src/tests/security/test_admin_password_budget_fail_open_override_guard.py
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from src.core.database.cache import rate_limit as rate_limit_mod

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/database/cache/rate_limit.py"
_ACCOUNT_PREFIX_MARKER = '"admin_login_account:",'


class _FaultyClient:
    """Valkey client that raises on every limiter operation."""

    def eval_lua(self, *_a: Any, **_k: Any) -> Any:
        raise rate_limit_mod.ValkeyOperationError("simulated backend fault")


def _install_fault(monkeypatch: pytest.MonkeyPatch) -> None:
    import utils.config as config

    monkeypatch.delenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", raising=False)
    monkeypatch.setattr(rate_limit_mod, "get_client", lambda: _FaultyClient())
    monkeypatch.setattr(rate_limit_mod, "is_available", lambda: True)
    monkeypatch.setattr(
        config,
        "get",
        lambda section, default=None: (
            {"fail_open_on_backend_error": True}
            if section == "rate_limiting"
            else default
        ),
    )


def test_shared_limiter_honours_fail_open_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Non-vacuity: the fault + override really does grant an ordinary key."""
    _install_fault(monkeypatch)
    assert rate_limit_mod.check_rate_limit("probe:key", 5, 900) == (True, 5)


def test_admin_password_account_budget_denies_fault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The account budget must deny the very fault the probe key was granted."""
    _install_fault(monkeypatch)
    allowed, remaining = rate_limit_mod.check_rate_limit(
        "admin_login_account:42", 5, 900
    )
    assert allowed is False, (
        "admin password guessing is unbounded during a Valkey fault: the "
        "account-scoped budget inherited the global fail-open override"
    )
    assert remaining == 0


def test_admin_budget_helper_denies_fault(monkeypatch: pytest.MonkeyPatch) -> None:
    """The real budget helper denies the fault instead of granting a guess."""
    import src.core.admin.auth.helpers as helpers

    _install_fault(monkeypatch)
    assert helpers._check_admin_password_budget(42) is False


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.security
def test_fail_closed_namespace_is_committed() -> None:
    """The namespace registration must live in HEAD, not just the working tree."""
    proc = _git("rev-parse", "HEAD")
    assert proc.returncode == 0, f"cannot resolve HEAD: {proc.stderr.strip()}"
    blob = _git("show", f"{proc.stdout.strip()}:{_TARGET}")
    assert blob.returncode == 0
    assert _ACCOUNT_PREFIX_MARKER in blob.stdout, (
        f"{_TARGET} in HEAD does not register admin_login_account: as fail-closed"
    )
