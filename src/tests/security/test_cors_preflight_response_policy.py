"""Browser CORS preflight replies must carry the canonical response policy.

Starlette's ``CORSMiddleware`` is registered at the perimeter and answers the
REAL browser preflight (``OPTIONS`` + ``Origin`` + ``Access-Control-Request-
Method``) itself, one layer outside ``SecurityHeadersMiddleware``. Exactly like
the inline ``CORSPreflightMiddleware`` (which only sees ``OPTIONS`` without a
requested method), those replies never travel back out through the response
policy, so the first response a browser sees from the API escaped without
``nosniff``, framing, ``Referrer-Policy``, CSP, HSTS or ``Permissions-Policy``.

The sibling regression (``src/tests/api/test_middleware_hardening_keyspace.py
::TestPreflightSecurityHeaders``) pinned the inline path only; these tests
drive the genuine browser preflight through the app so the outer path cannot
silently regress again.
"""

import pytest
from starlette.middleware.cors import CORSMiddleware

pytestmark = [pytest.mark.security, pytest.mark.api]

_PREFLIGHT = {
    "Access-Control-Request-Method": "POST",
    "Access-Control-Request-Headers": "Content-Type",
}


def _policy_headers(response) -> dict:
    return {k.lower(): v for k, v in response.headers.items()}


def _assert_canonical_policy(headers: dict) -> None:
    assert headers.get("x-content-type-options") == "nosniff"
    assert headers.get("x-frame-options") == "SAMEORIGIN"
    assert headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert headers.get("x-permitted-cross-domain-policies") == "none"
    assert "content-security-policy" in headers
    assert headers.get("strict-transport-security", "").startswith("max-age=")
    assert "permissions-policy" in headers


def _allowed_origin(app) -> str:
    """An origin the app itself enforces, not a fresh config read.

    ``get_api_config()`` is a process-wide memo: a file that monkeypatches the
    config leaves it holding a value this app was not built with, and the
    preflight would then be judged against an origin the middleware never saw.
    Read the allowlist the ``CORSMiddleware`` in this app was constructed with.
    """
    for middleware in app.user_middleware:
        if middleware.cls is CORSMiddleware:
            origins = middleware.kwargs.get("allow_origins") or ()
            origin = next(iter(origins), None)
            if origin and origin != "*":
                return origin
    pytest.skip("no explicit CORS origin configured")


def test_allowed_preflight_carries_security_headers(test_client):
    origin = _allowed_origin(test_client.app)
    response = test_client.options(
        "/api/v1/auth/login", headers={"Origin": origin, **_PREFLIGHT}
    )
    assert response.status_code == 200
    headers = _policy_headers(response)
    _assert_canonical_policy(headers)
    # The policy stamp must not eat the CORS grant itself.
    assert headers.get("access-control-allow-origin") == origin
    assert headers.get("access-control-allow-credentials") == "true"


def test_rejected_origin_preflight_carries_security_headers(test_client):
    response = test_client.options(
        "/api/v1/auth/login",
        headers={"Origin": "https://evil.example", **_PREFLIGHT},
    )
    assert response.status_code == 400
    headers = _policy_headers(response)
    _assert_canonical_policy(headers)
    # A rejected origin is never echoed, on the preflight or after stamping.
    assert "access-control-allow-origin" not in headers


def test_disallowed_method_preflight_carries_security_headers(test_client):
    origin = _allowed_origin(test_client.app)
    response = test_client.options(
        "/api/v1/auth/login",
        headers={"Origin": origin, "Access-Control-Request-Method": "TRACE"},
    )
    assert response.status_code == 400
    _assert_canonical_policy(_policy_headers(response))
