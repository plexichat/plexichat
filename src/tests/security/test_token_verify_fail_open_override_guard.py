"""Token-verification guess budget must stay fail-closed under the fail-open override.

``check_rate_limit`` honours the operator-wide
``rate_limiting.fail_open_on_backend_error`` escape hatch: on a limiter backend
fault it returns ``(True, limit)`` instead of denying. The
``token_verify:<source ip>`` budget is the only shared throttle on the online
verification of bearer tokens. Both verifier mirrors call it before any cache
or DB work, and neither route carries a per-route ``@rate_limit`` to fall back
on. For an unregistered namespace a Valkey fault does not raise through
``check_rate_limit`` -- it hands back an allowance. One config line plus a
limiter outage therefore lifts that bound with no code change to either
verifier, leaving token verification (including candidate-token guessing from
one source) unbounded.

These tests first prove the corridor is real (fault + override grants an
ordinary key), then prove the token-verification key denies that same fault at
both the helper and the real verifier call site, and pin the namespace
registration to the committed tree so a stale staged copy cannot silently
revert it.

Run with: pytest -n 0 src/tests/security/test_token_verify_fail_open_override_guard.py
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
_PREFIX_MARKER = '"token_verify:",'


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


@pytest.mark.parametrize(
    "key",
    (
        "token_verify:203.0.113.7",  # IPv4 source
        "token_verify:2001:db8::1",  # IPv6 source
    ),
)
def test_token_verify_budget_denies_fault(
    monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    """The token-verification budget must deny the very fault the probe passed."""
    _install_fault(monkeypatch)
    # Harness proof: the global override is live for an ordinary key.
    assert rate_limit_mod.check_rate_limit("probe:key", 5, 900)[0] is True
    allowed, remaining = rate_limit_mod.check_rate_limit(key, 100, 60)
    assert allowed is False, (
        "token verification from one source is unbounded during a limiter fault: "
        "the token_verify budget inherited the global fail-open override"
    )
    assert remaining == 0


def test_both_verifier_mirrors_deny_fault(monkeypatch: pytest.MonkeyPatch) -> None:
    """The real verify_token call sites deny the fault instead of passing a guess."""
    from src.core.auth.exceptions import TokenInvalidError
    from src.core.auth.managers.session.lifecycle import LifecycleMixin
    from src.core.auth.managers.session.verification import VerificationMixin

    _install_fault(monkeypatch)
    reached_core = []

    def _record(self: Any, *_a: Any, **_k: Any) -> Any:
        reached_core.append(self)
        return object()

    monkeypatch.setattr(VerificationMixin, "_verify_token", _record)
    monkeypatch.setattr(LifecycleMixin, "_verify_token", _record)

    class _VerificationStub(VerificationMixin):
        def __init__(self) -> None:
            self._config = {"security": {"token_verify_rate_limit": 100}}
            self._db = object()

    class _LifecycleStub(LifecycleMixin):
        def __init__(self) -> None:
            self._config = {"security": {"token_verify_rate_limit": 100}}
            self._db = object()

    token = "123456789." + "a" * 43
    for stub in (_VerificationStub(), _LifecycleStub()):
        with pytest.raises(TokenInvalidError):
            stub.verify_token(token, ip_address="203.0.113.7")

    assert reached_core == [], (
        "a faulted limiter must not let a candidate token reach core"
    )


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
    assert _PREFIX_MARKER in blob.stdout, (
        f"{_TARGET} in HEAD does not register token_verify: as fail-closed"
    )
