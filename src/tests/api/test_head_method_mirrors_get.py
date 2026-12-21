"""HEAD must be answered by the GET route it mirrors.

FastAPI 0.140 no longer adds HEAD to GET routes (Starlette's own ``Route``
still does), so every GET endpoint outside the explicitly registered
attachment surface answered HEAD with ``405 Method Not Allowed``. RFC 9110
section 9.3.2 defines HEAD as identical to GET except that the server sends no
content, so the dispatch has to reuse the GET route: a separately registered
HEAD route could drift from it and silently skip the authorization
dependencies, rate-limit bucket or middleware gates that GET enforces.

These tests pin, on representative routes:

* the headers a HEAD response carries are exactly the matching GET's
  (Content-Type, Cache-Control, ETag, Vary, Content-Length);
* the response has no body;
* an unauthenticated HEAD is rejected exactly like an unauthenticated GET
  (the route's auth dependency runs), and an authenticated HEAD answers 200.
"""

from __future__ import annotations

import pytest

# Headers HTTP requires a HEAD response to mirror from the matching GET.
_MIRRORED_HEADERS = (
    "content-type",
    "cache-control",
    "etag",
    "vary",
    "content-length",
)


def _assert_head_mirrors_get(client, path, headers=None, params=None):
    get = client.get(path, headers=headers, params=params)
    head = client.head(path, headers=headers, params=params)
    assert head.status_code == get.status_code, (
        path,
        get.status_code,
        head.status_code,
    )
    assert head.content == b"", path
    for name in _MIRRORED_HEADERS:
        assert head.headers.get(name) == get.headers.get(name), (path, name)
    return get, head


def test_head_mirrors_get_on_public_json_route(test_client):
    get, head = _assert_head_mirrors_get(test_client, "/api/v1/health")

    assert get.status_code == 200
    # The body is suppressed, not the declared length: a HEAD response must
    # carry the Content-Length the GET would have sent.
    assert head.headers["content-length"] == str(len(get.content))
    assert head.headers["content-type"].startswith("application/json")
    assert head.headers["cache-control"] == "no-store"


def test_head_mirrors_get_on_etag_route(test_client):
    # The default avatar SVG is a real body with an ETag and a no-store policy,
    # exactly the shape of response a cache revalidates with HEAD. An allowed
    # Origin makes CORS add its Vary too, so that header is mirrored as well.
    get, head = _assert_head_mirrors_get(
        test_client,
        "/api/v1/avatars/users/730461",
        headers={"Origin": "http://testserver"},
    )

    assert get.status_code == 200
    assert get.headers["vary"]
    assert head.headers["etag"]
    assert head.headers["content-length"] == str(len(get.content))
    assert head.headers["content-type"] == get.headers["content-type"]


def test_head_cannot_bypass_auth_dependency(test_client):
    # ``GET /users/@me`` depends on ``get_current_user``; HEAD must hit the
    # same dependency (401) instead of answering 405 or, worse, 200.
    get = test_client.get("/api/v1/users/@me")
    head = test_client.head("/api/v1/users/@me")

    assert get.status_code == 401
    assert head.status_code == get.status_code
    assert head.content == b""


def test_head_mirrors_authenticated_get(test_client, logged_in_user):
    _user, token, _auth_manager, _username = logged_in_user
    headers = {"Authorization": f"Bearer {token}"}

    get, head = _assert_head_mirrors_get(
        test_client, "/api/v1/users/@me", headers=headers
    )

    assert get.status_code == 200
    assert head.status_code == 200
    assert head.headers["content-length"] == str(len(get.content))


def test_head_still_rejected_where_get_is_rejected(test_client):
    # A POST-only route has no GET (and therefore no HEAD) representation:
    # the rewrite must not invent one.
    get = test_client.get("/api/v1/auth/login")
    head = test_client.head("/api/v1/auth/login")

    assert get.status_code == 405
    assert head.status_code == 405


@pytest.mark.asyncio
async def test_head_body_is_emptied_at_the_asgi_boundary():
    """The app itself never forwards content for HEAD.

    Uvicorn also drops the body for HEAD, but the app must not rely on the
    server for it: the GET handler runs in full (its headers and side effects
    are the GET ones), so its body messages are emptied before they leave.
    """
    from src.api.middleware.head_method import _header_only_send

    sent = []

    async def send(message):
        sent.append(message)

    wrapped = _header_only_send(send)
    await wrapped({"type": "http.response.body", "body": b"secret", "more_body": True})
    await wrapped({"type": "http.response.pathsend", "path": "/tmp/secret"})

    assert sent == [
        {"type": "http.response.body", "body": b"", "more_body": True},
        {"type": "http.response.body", "body": b""},
    ]


def _effective_routes(router):
    """Every concrete route, with include prefixes/contexts applied."""
    for route in router.routes:
        contexts = getattr(route, "effective_route_contexts", None)
        if contexts is not None:
            yield from contexts()
        elif hasattr(route, "methods") and hasattr(route, "path"):
            yield route


def test_head_serving_routes_share_the_get_handler(test_client):
    """A route that serves HEAD itself must not be weaker than its GET.

    ``HeadMethodMiddleware`` deliberately leaves explicit HEAD routes alone
    (the attachment endpoint closes the storage stream without building the
    body iterator). That exemption is only safe while the HEAD handler is the
    GET handler: a separate HEAD-only endpoint could drift and skip the
    authorization dependencies the GET route enforces.
    """
    by_path = {}
    for route in _effective_routes(test_client.app.router):
        methods = getattr(route, "methods", None) or set()
        if "GET" in methods or "HEAD" in methods:
            by_path.setdefault(route.path, []).append(route)

    checked = 0
    for path, routes in by_path.items():
        gets = [r for r in routes if "GET" in (r.methods or ())]
        heads = [r for r in routes if "HEAD" in (r.methods or ())]
        if not gets or not heads:
            continue
        for head in heads:
            if head in gets:
                continue  # one route object serves both methods
            assert any(head.endpoint is get.endpoint for get in gets), path
            checked += 1

    # Non-vacuous: the attachment HEAD route is a separate route from its GET.
    assert checked >= 1
