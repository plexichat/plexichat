"""Regression: every documentation HTML surface carries a nonce-based CSP.

The docs portal is HTML with inline bootstrap scripts (theme toggle, spec
status banner, nav toggles, env generator) and also wraps FastAPI's Swagger UI
and ReDoc templates. None of those handlers set a CSP, so the API perimeter
stamped its permissive SPA fallback -- ``script-src 'self' 'unsafe-inline'
'unsafe-eval'`` -- onto every docs response, from the same origin that hosts
the authenticated admin UI.

These tests fetch the real responses through the full middleware stack and
parse the header: scripts must be admitted by a per-response nonce (never
``'unsafe-inline'``/``'unsafe-eval'``), the document baseline must pin
``object-src``, ``base-uri`` and ``frame-ancestors``, and the connect/img/media
allowlists must not be wildcards. Inline handler attributes cannot be
nonce'd, so the served markup must no longer use them.
"""

import re

import pytest

_CSP = "content-security-policy"

DOCS_PATHS = [
    "/docs/api",
    "/docs/api/websocket",
    "/docs/api/websocket/connection",
    "/docs/api/client-development/websocket",
    "/docs/api/deployment/env-generator",
    "/docs",
    "/redoc",
]

_SCRIPT_TAG = re.compile(r"<script\b[^>]*>", re.IGNORECASE)
_INLINE_HANDLER = re.compile(r"\bon(?:click|load|error|change)=", re.IGNORECASE)


def _directives(csp: str) -> dict[str, tuple[str, ...]]:
    parsed: dict[str, tuple[str, ...]] = {}
    for chunk in csp.split(";"):
        tokens = chunk.strip().split()
        if tokens:
            parsed[tokens[0].lower()] = tuple(tokens[1:])
    return parsed


@pytest.mark.parametrize("path", DOCS_PATHS)
def test_docs_html_is_served_with_a_nonce_based_csp(test_client, path):
    response = test_client.get(path)

    assert response.status_code == 200, path
    assert response.headers["content-type"].startswith("text/html")
    csp = response.headers[_CSP]
    directives = _directives(csp)

    script_src = directives["script-src"]
    assert not any(
        token in {"'unsafe-inline'", "'unsafe-eval'"} for token in script_src
    ), csp
    nonces = [token for token in script_src if token.startswith("'nonce-")]
    assert len(nonces) == 1, csp
    nonce = nonces[0][len("'nonce-") : -1]

    assert directives["object-src"] == ("'none'",), csp
    assert directives["base-uri"] == ("'self'",), csp
    assert directives["frame-ancestors"] == ("'none'",), csp
    for directive in ("connect-src", "img-src"):
        assert "*" not in directives.get(directive, ()), csp
    assert "*" not in directives.get("media-src", ()), csp

    scripts = _SCRIPT_TAG.findall(response.text)
    assert scripts, "docs page should contain scripts"
    for tag in scripts:
        assert f'nonce="{nonce}"' in tag, tag

    assert not _INLINE_HANDLER.search(response.text)


def test_docs_csp_nonce_is_fresh_per_response(test_client):
    first = test_client.get("/docs/api").headers[_CSP]
    second = test_client.get("/docs/api").headers[_CSP]

    assert _directives(first)["script-src"] != _directives(second)["script-src"]
