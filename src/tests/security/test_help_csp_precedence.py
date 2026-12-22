"""Regression: help pages keep their locked-down CSP past the response policy.

``/help`` lives under the API prefix but is not an API response: the perimeter
classified it as a SPA path and replaced the handler's policy --
``default-src 'none'`` with no script source at all -- with the SPA fallback,
the widest script policy in the codebase (``'unsafe-inline'``/``'unsafe-eval'``).
The help documents are static HTML with inline styles only, so the strict
policy is the correct canonical value for the path.
"""

import pytest

from src.api.middleware.response_policy import (
    CSP_HELP,
    CSP_SPA,
    enforce_response_policy,
)

_CSP = b"content-security-policy"

HELP_PATHS = [
    "/api/v1/help/security-logout",
    "/api/v1/help/access-blocked",
]


def _directives(csp: str) -> dict[str, tuple[str, ...]]:
    parsed: dict[str, tuple[str, ...]] = {}
    for chunk in csp.split(";"):
        tokens = chunk.strip().split()
        if tokens:
            parsed[tokens[0].lower()] = tuple(tokens[1:])
    return parsed


def _csp_values(headers):
    return [value for name, value in headers if name.lower() == _CSP]


@pytest.mark.parametrize("path", HELP_PATHS)
def test_help_pages_are_served_with_the_locked_down_csp(test_client, path):
    response = test_client.get(path)

    assert response.status_code == 200, path
    assert response.headers["content-type"].startswith("text/html")
    csp = response.headers["content-security-policy"]
    directives = _directives(csp)

    assert csp != CSP_SPA.decode()
    assert directives["default-src"] == ("'none'",), csp
    assert "script-src" not in directives, csp
    assert "'unsafe-eval'" not in csp
    assert directives["base-uri"] == ("'none'",), csp
    assert directives["form-action"] == ("'none'",), csp
    assert directives["frame-ancestors"] == ("'self'",), csp


def test_help_handler_policy_and_canonical_value_do_not_drift():
    """The handler's defence-in-depth header must equal the enforced policy."""
    from src.api.routes.help import _HELP_CSP

    assert _HELP_CSP == CSP_HELP.decode()


def test_spa_paths_still_get_the_spa_fallback():
    final = enforce_response_policy(
        [(b"Content-Type", b"text/html; charset=utf-8")],
        path="/app/login",
        api_prefix="/api/v1",
    )
    assert _csp_values(final) == [CSP_SPA]
