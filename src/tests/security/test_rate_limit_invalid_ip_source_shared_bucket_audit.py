"""Unparseable source strings must not mint a fresh brute-force bucket.

Follow-up to the invite guess-key audit: the limiter principal helper
``normalise_ip_address`` validates parseable addresses but returns *any*
bounded, unparseable string verbatim (it only folds oversized/control-char
input onto ``INVALID_IP_PRINCIPAL``). Every per-IP rate-limit bucket is keyed
through that helper, including the strict brute-force caps on anonymous auth
routes (login / 2FA / password-reset). A hostile malformed source string
therefore selects its own bucket: two different spellings get two fresh
budgets and neither request reaches a 429.

The fix re-validates the bounded candidate with ``ipaddress.ip_address()`` and
folds every non-IP onto the single shared ``invalid-ip`` floor, exactly as the
invite and download-ticket guess keys do. These tests are non-vacuous: on the
unfixed tree all assertions below about a shared bucket / 429 fail.

Run with::

    pytest src/tests/security/test_rate_limit_invalid_ip_source_shared_bucket_audit.py -q -n 0
"""

from __future__ import annotations

import ast
import ipaddress
import subprocess
import textwrap
from pathlib import Path

import pytest

from src.core.ratelimit.manager.constants import MAX_COMPONENT_KEY_LENGTH
from src.core.ratelimit.manager.core import RateLimitManager
from src.core.ratelimit.manager.principals import (
    INVALID_IP_PRINCIPAL,
    normalise_ip_address,
)
from src.core.ratelimit.models import (
    BucketType,
    RateLimitAlgorithm,
    RateLimitConfig,
)

pytestmark = [pytest.mark.security, pytest.mark.ratelimit, pytest.mark.unit]

HOSTILE_A = "attacker-chosen-source-A"
HOSTILE_B = "attacker-chosen-source-B"
# Strict brute-force cap: POST /auth/password-reset/request is 3 / hour, no
# burst (see src/core/ratelimit/config.py DEFAULT_ROUTE_LIMITS).
ROUTE = "POST /auth/password-reset/request"
ROUTE_PATH = "/api/v1/auth/password-reset/request"


def _folds_invalid_ip(source: str) -> bool:
    """Whether a ``ValueError`` handler returns the shared invalid-ip floor.

    Pins the behaviour rather than a comment: the handler body may gain
    explanation without weakening the fold, and a reverted ``return candidate``
    is still detected.
    """
    try:
        tree = ast.parse(textwrap.dedent(source))
    except SyntaxError:
        return False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try):
            continue
        for handler in node.handlers:
            if not (
                isinstance(handler.type, ast.Name) and handler.type.id == "ValueError"
            ):
                continue
            for stmt in handler.body:
                if (
                    isinstance(stmt, ast.Return)
                    and isinstance(stmt.value, ast.Name)
                    and stmt.value.id == "INVALID_IP_PRINCIPAL"
                ):
                    return True
    return False


def _manager() -> RateLimitManager:
    # Tight per-route guess budget; a roomy per-IP bucket so the *route*
    # brute-force cap is what denies the second guess in both calls.
    guess_cfg = RateLimitConfig(
        requests=1,
        window_seconds=3600,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
    )
    roomy_cfg = RateLimitConfig(
        requests=1000,
        window_seconds=3600,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.ROUTE,
    )
    return RateLimitManager(
        route_configs={ROUTE: guess_cfg},
        ip_config=roomy_cfg,
        enable_global_limit=False,
    )


def test_inputs_are_genuinely_unparseable_and_bounded() -> None:
    """Premise guard: no assertion below can pass on a parseable-IP technicality."""
    for hostile in (HOSTILE_A, HOSTILE_B):
        with pytest.raises(ValueError):
            ipaddress.ip_address(hostile)
        assert hostile.strip() == hostile
        assert 0 < len(hostile) <= MAX_COMPONENT_KEY_LENGTH
    assert HOSTILE_A != HOSTILE_B
    assert HOSTILE_A not in (None, INVALID_IP_PRINCIPAL)


def test_two_malformed_sources_share_one_principal() -> None:
    assert normalise_ip_address(HOSTILE_A) == INVALID_IP_PRINCIPAL
    assert normalise_ip_address(HOSTILE_B) == INVALID_IP_PRINCIPAL


def test_two_malformed_sources_share_one_bruteforce_bucket() -> None:
    manager = _manager()
    results = [
        manager.check_rate_limit(ip_address=source, route=ROUTE)
        for source in (HOSTILE_A, HOSTILE_B)
    ]
    assert [r.allowed for r in results] == [True, False], (
        "two malformed source strings each got a fresh brute-force budget"
    )
    assert results[0].bucket_key == results[1].bucket_key, (
        "the two guesses must be charged to one shared bucket"
    )
    assert "invalid-ip" in results[1].bucket_key


@pytest.mark.asyncio
async def test_two_malformed_sources_share_one_429_budget(setup_ratelimit) -> None:
    """End to end: alternating hostile sources cannot dodge the 3/hour cap."""
    from unittest.mock import patch

    from src.api.middleware.authentication import AuthenticationMiddleware
    from src.api.middleware.rate_limiting import get_user_info_from_request
    from src.core.ratelimit.middleware import RateLimitMiddlewareASGI

    async def _drive(peer_ip: str) -> int:
        scope = {
            "type": "http",
            "method": "POST",
            "path": ROUTE_PATH,
            "headers": [(b"host", b"testserver")],
            "query_string": b"",
            "scheme": "http",
            "server": ("testserver", 80),
            "client": (peer_ip, 12345),
        }

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        statuses: list[int] = []

        async def send(message):
            if message["type"] == "http.response.start":
                statuses.append(message["status"])

        async def ok_app(_scope, _receive, send_message):
            await send_message(
                {"type": "http.response.start", "status": 200, "headers": []}
            )
            await send_message({"type": "http.response.body", "body": b"ok"})

        middleware = RateLimitMiddlewareASGI(
            app=ok_app,
            get_user_info=get_user_info_from_request,
            include_headers_on_success=False,
        )
        with (
            patch("src.api.is_self_test_request", return_value=False),
            patch("src.api.get_auth", return_value=None),
            patch("src.api.get_db", return_value=None),
        ):
            await AuthenticationMiddleware(middleware)(scope, receive, send)
        return statuses[-1]

    statuses = []
    for i in range(4):
        statuses.append(await _drive(HOSTILE_A if i % 2 == 0 else HOSTILE_B))

    # Unfixed: two caller-chosen malformed sources -> two fresh 3/hour buckets,
    # two guesses each, so all four requests are allowed. Fixed: all four fold
    # onto one bucket and the fourth request is throttled with a 429.
    assert statuses == [200, 200, 200, 429], (
        f"malformed source rotation produced {statuses}; "
        "the strict per-IP password-reset brute-force cap was bypassed"
    )


# --- Committed-tree pin --------------------------------------------------


_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/ratelimit/manager/principals.py"


def _git(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=cwd or _REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_pin_present_in_committed_tree() -> None:
    sha = _git("rev-parse", "HEAD")
    assert sha.returncode == 0, sha.stderr
    blob = _git("show", f"{sha.stdout.strip()}:{_TARGET}")
    assert blob.returncode == 0, blob.stderr
    assert _folds_invalid_ip(blob.stdout), (
        "committed principals.py does not fold unparseable IPs into the shared "
        "invalid-ip principal; a malformed source can mint a fresh "
        "brute-force bucket"
    )


def test_pin_non_vacuous() -> None:
    reverted = (
        "    try:\n"
        "        parsed = ipaddress.ip_address(candidate)\n"
        "    except ValueError:\n"
        "        # Unparseable but bounded input stays attributable and limited\n"
        "        # verbatim; none of the checks above are weakened.\n"
        "        return candidate\n"
    )
    assert not _folds_invalid_ip(reverted)
