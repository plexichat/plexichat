"""Regression: every canonical response CSP explicitly disables object content.

``object-src`` falls back to ``default-src``, so without an explicit directive
a future relaxation of the SPA ``default-src`` would silently re-enable
``<object>`` / ``<embed>`` loading. The middleware also replaces any handler-
supplied CSP, so a client-influenced value cannot reintroduce it.
"""

from src.api.middleware.response_policy import (
    CSP_API,
    CSP_MEDIA,
    CSP_SPA,
    enforce_response_policy,
)

_CSP = b"content-security-policy"


def _csp_values(headers):
    return [value for name, value in headers if name.lower() == _CSP]


def test_all_canonical_csps_pin_object_src_none():
    for csp in (CSP_API, CSP_MEDIA, CSP_SPA):
        assert b"object-src 'none'" in csp


def test_every_path_gets_explicit_object_src_none():
    for path, expected in (
        ("/api/v1/users", CSP_API),
        ("/api/v1/media/123", CSP_MEDIA),
        ("/app/login", CSP_SPA),
    ):
        final = enforce_response_policy([], path=path, api_prefix="/api/v1")
        assert _csp_values(final) == [expected]
        assert b"object-src 'none'" in _csp_values(final)[0]


def test_handler_supplied_csp_cannot_reintroduce_object_src():
    final = enforce_response_policy(
        [(b"Content-Security-Policy", b"default-src *; object-src 'self'")],
        path="/app/login",
        api_prefix="/api/v1",
    )
    assert _csp_values(final) == [CSP_SPA]
