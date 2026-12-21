"""Regression: a strict nonce-based document policy must not be downgraded.

``enforce_response_policy`` replaces every handler-supplied CSP with the
canonical static value for the path. The admin UI serves its HTML from under the
API prefix and protects its inline bootstrap with a per-response nonce, so the
replacement stamped ``default-src 'none'`` on the admin pages and every
nonce'd script/style was blocked -- the nonce existed in the markup and in the
handler's header, but never in the policy the browser received.

The replacement is there to stop a handler from *weakening* a browser
decision, so a policy that keeps the restrictive baseline (default-src limited
to the document, script-src limited to nonces/hashes plus own bundles,
restrictive framing/base-uri) is retained. A nonce-shaped weakening is still
replaced.
"""

import pytest

from src.api.middleware.response_policy import (
    CSP_API,
    enforce_response_policy,
)
from src.utils.security import build_admin_csp_header

_CSP = b"content-security-policy"


def _csp_values(headers):
    return [value for name, value in headers if name.lower() == _CSP]


def _policy(csp: str, content_type: bytes = b"text/html; charset=utf-8"):
    return [
        (b"Content-Type", content_type),
        (b"Content-Security-Policy", csp.encode()),
    ]


def test_admin_nonce_csp_is_preserved_on_admin_html():
    admin_csp = build_admin_csp_header("abc123")
    final = enforce_response_policy(
        _policy(admin_csp), path="/api/v1/admin/login", api_prefix="/api/v1"
    )
    assert _csp_values(final) == [admin_csp.encode()]


def test_nonce_csp_on_a_non_document_is_still_replaced():
    admin_csp = build_admin_csp_header("abc123")
    final = enforce_response_policy(
        _policy(admin_csp, content_type=b"application/json"),
        path="/api/v1/admin/login",
        api_prefix="/api/v1",
    )
    assert _csp_values(final) == [CSP_API]


@pytest.mark.parametrize(
    "weakened",
    [
        # default-src unrestricted
        "default-src *; script-src 'nonce-abc'",
        # no default-src at all
        "script-src 'nonce-abc'",
        # inline/eval re-enabled next to the nonce
        "default-src 'self'; script-src 'nonce-abc' 'unsafe-inline'",
        "default-src 'self'; script-src 'nonce-abc' 'unsafe-eval'",
        # framing reopened
        "default-src 'self'; script-src 'nonce-abc'; frame-ancestors *",
        # base-uri reopened
        "default-src 'self'; script-src 'nonce-abc'; base-uri *",
    ],
)
def test_nonce_shaped_weakening_is_replaced_by_canonical_api_csp(weakened):
    final = enforce_response_policy(
        _policy(weakened), path="/api/v1/admin/login", api_prefix="/api/v1"
    )
    assert _csp_values(final) == [CSP_API]


def test_plain_document_without_nonce_still_gets_canonical_csp():
    final = enforce_response_policy(
        _policy("default-src 'self'"),
        path="/api/v1/admin/login",
        api_prefix="/api/v1",
    )
    assert _csp_values(final) == [CSP_API]
