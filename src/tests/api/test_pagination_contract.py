"""Uniform pagination contract for the list endpoints.

The contract is pinned per *family* (messages, members, notifications,
sessions, audit log, search), not per endpoint: the operations are enumerated
from the real app's OpenAPI schema so the matrix cannot silently rot when a
route moves, and each family is driven once through the HTTP boundary.

Families legitimately diverge on the response envelope (a bare array for
messages/sessions/server audit, ``items``/``has_more`` for members,
``notifications``/counts for notifications, ``results``/``next_cursor`` for
search). What must not diverge is the input contract:

* ``limit``/``per_page`` is declared ``1..max`` and an out-of-range value is
  rejected with the documented ``400`` envelope before a handler runs;
* ``offset``/``page``, where present, is bounded on both sides;
* cursor parameters are strings, an unparseable id cursor is a ``400``, and a
  malformed search cursor restarts at the first page instead of raising;
* an empty page is well formed and carries no ``has_more``/``next_cursor``.
"""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.api

_PAGINATION_NAMES = {
    "limit",
    "offset",
    "page",
    "per_page",
    "before",
    "after",
    "before_id",
    "after_id",
    "cursor",
}
_CURSOR_NAMES = {"before", "after", "before_id", "after_id", "cursor"}

# Exact path templates, matched against the app schema. A rename drops the
# family to zero operations and fails the enumeration test instead of quietly
# testing nothing.
_FAMILIES = {
    "messages": ["/api/v1/channels/{channel_id}/messages"],
    "members": ["/api/v1/servers/{server_id}/members"],
    "notifications": ["/api/v1/users/@me/notifications"],
    "sessions": ["/api/v1/auth/sessions"],
    "audit_log": [
        "/api/v1/servers/{server_id}/audit-logs",
        "/api/v1/features/users/@me/audit-logs",
        "/api/v1/admin/audit/logs",
    ],
    "search": [
        "/api/v1/search/messages",
        "/api/v1/search/users",
        "/api/v1/search/servers",
        "/api/v1/search/discovery/servers",
    ],
}

# Documented envelope fields per representative operation. ``array`` pins a
# bare JSON array; a set pins the top-level object keys.
_ENVELOPES = {
    "/api/v1/channels/{channel_id}/messages": "array",
    "/api/v1/servers/{server_id}/members": {"items", "has_more"},
    "/api/v1/users/@me/notifications": {
        "notifications",
        "unread_count",
        "total_unread",
    },
    "/api/v1/auth/sessions": "array",
    "/api/v1/servers/{server_id}/audit-logs": "array",
    "/api/v1/search/messages": {"results", "next_cursor"},
}


def _schema() -> dict:
    from src.api import create_app

    return create_app(enable_rate_limiting=False).openapi()


def _paginated_operations(schema: dict) -> dict:
    found = {}
    for family, paths in _FAMILIES.items():
        operations = []
        for path in paths:
            operation = schema["paths"].get(path, {}).get("get")
            assert operation is not None, f"{family}: missing GET {path}"
            params = [
                param
                for param in operation.get("parameters", [])
                if param.get("in") == "query"
                and param["name"].lower() in _PAGINATION_NAMES
            ]
            assert params, f"{family}: {path} declares no pagination parameter"
            operations.append((path, operation, params))
        found[family] = operations
    return found


def _param_schema(param: dict) -> dict:
    schema = param.get("schema", {})
    while "anyOf" in schema:
        schema = next(
            branch for branch in schema["anyOf"] if branch.get("type") != "null"
        )
    return schema


@pytest.mark.parametrize("family", sorted(_FAMILIES), ids=sorted(_FAMILIES))
def test_every_family_declares_bounded_pagination(family):
    schema = _schema()
    operations = _paginated_operations(schema)[family]

    for path, _operation, params in operations:
        for param in params:
            name = param["name"].lower()
            declared = _param_schema(param)
            if name in {"limit", "per_page"}:
                assert declared.get("minimum") == 1, (path, name, declared)
                assert isinstance(declared.get("maximum"), int), (path, name, declared)
            elif name == "offset":
                assert declared.get("minimum") == 0, (path, name, declared)
                assert isinstance(declared.get("maximum"), int), (path, name, declared)
            elif name == "page":
                assert declared.get("minimum") == 1, (path, name, declared)
                assert isinstance(declared.get("maximum"), int), (path, name, declared)
            elif name in _CURSOR_NAMES:
                # ``before``/``after`` on the message routes are intentionally
                # untyped at the schema level and validated as snowflakes by
                # the handler; everything else declares a string.
                assert declared.get("type") in {"string", None}, (
                    path,
                    name,
                    declared,
                )


def test_envelopes_stay_documented_shape():
    schema = _schema()
    components = schema.get("components", {}).get("schemas", {})

    def resolve(node):
        while "$ref" in node:
            node = components[node["$ref"].rsplit("/", 1)[-1]]
        return node

    for path, expected in _ENVELOPES.items():
        response = schema["paths"][path]["get"]["responses"]["200"]
        body = resolve(response["content"]["application/json"]["schema"])
        if expected == "array":
            assert body.get("type") == "array", (path, body)
        else:
            assert set(resolve(body).get("properties", {})) >= expected, path


@pytest.fixture()
def owned_server(test_user, server_manager):
    server = server_manager.create_server(test_user.id, "pagination contract")
    channel = server_manager.create_channel(
        test_user.id,
        server.id,
        "general",
        channel_type=server_manager.ChannelType.TEXT,
    )
    return server, channel


@pytest.mark.parametrize(
    "url_template, over_limit",
    [
        ("/api/v1/channels/{channel}/messages?limit={value}", "101"),
        ("/api/v1/servers/{server}/members?limit={value}", "201"),
        ("/api/v1/users/@me/notifications?limit={value}", "101"),
        ("/api/v1/auth/sessions?limit={value}", "201"),
        ("/api/v1/features/users/@me/audit-logs?limit={value}", "101"),
        ("/api/v1/search/messages?query=x&limit={value}", "101"),
    ],
    ids=["messages", "members", "notifications", "sessions", "audit_log", "search"],
)
@pytest.mark.parametrize("value", ["0", "-1", "abc", "1.5", "{over}"])
def test_out_of_range_limit_is_rejected(
    test_client, auth_headers, owned_server, url_template, over_limit, value
):
    server, channel = owned_server
    value = value.replace("{over}", over_limit)
    url = url_template.format(server=server.id, channel=channel.id, value=value)

    response = test_client.get(url, headers=auth_headers)

    assert response.status_code == 400, (url, response.text)


@pytest.mark.parametrize(
    "url_template",
    [
        "/api/v1/auth/sessions?offset={value}",
        "/api/v1/search/discovery/servers?offset={value}",
    ],
    ids=["sessions", "search_discovery"],
)
@pytest.mark.parametrize("value", ["-1", "abc", "1.5", "1000001"])
def test_out_of_range_offset_is_rejected(
    test_client, auth_headers, url_template, value
):
    response = test_client.get(url_template.format(value=value), headers=auth_headers)

    assert response.status_code == 400, (url_template, value, response.text)


@pytest.mark.parametrize(
    "url_template",
    [
        "/api/v1/channels/{channel}/messages?before={value}",
        "/api/v1/servers/{server}/members?after={value}",
    ],
    ids=["messages_before", "members_after"],
)
@pytest.mark.parametrize("value", ["abc", "-1", "1.5"])
def test_malformed_id_cursor_is_rejected(
    test_client, auth_headers, owned_server, url_template, value
):
    server, channel = owned_server
    url = url_template.format(server=server.id, channel=channel.id, value=value)

    response = test_client.get(url, headers=auth_headers)

    assert response.status_code == 400, (url, response.text)


def test_over_long_search_cursor_is_rejected(test_client, auth_headers):
    response = test_client.get(
        "/api/v1/search/messages",
        params={"query": "x", "cursor": "a" * 513},
        headers=auth_headers,
    )

    assert response.status_code == 400, response.text


def test_malformed_search_cursor_restarts_instead_of_failing(test_client, auth_headers):
    response = test_client.get(
        "/api/v1/search/messages",
        params={"query": "no-hit-contract", "cursor": "not-a-real-cursor"},
        headers=auth_headers,
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["results"] == []
    assert body["next_cursor"] is None


def test_empty_pages_are_well_formed(
    test_client, auth_headers, test_user, owned_server
):
    server, channel = owned_server
    roster = test_client.get(
        f"/api/v1/servers/{server.id}/members",
        params={"limit": 200},
        headers=auth_headers,
    ).json()["items"]
    after_last = roster[-1]["member_id"]
    empty = [
        (
            f"/api/v1/channels/{channel.id}/messages",
            lambda body: body == [],
        ),
        (
            f"/api/v1/servers/{server.id}/members?after={after_last}",
            lambda body: body["items"] == [] and body["has_more"] is False,
        ),
        (
            "/api/v1/users/@me/notifications",
            lambda body: (
                body["notifications"] == []
                and body["unread_count"] == 0
                and body["total_unread"] == 0
            ),
        ),
        (
            "/api/v1/search/messages?query=no-hit-contract",
            lambda body: body["results"] == [] and body["next_cursor"] is None,
        ),
    ]
    for url, predicate in empty:
        response = test_client.get(url, headers=auth_headers)
        assert response.status_code == 200, (url, response.text)
        assert predicate(response.json()), url


def test_members_has_more_is_exact_on_a_full_page(
    test_client, auth_headers, test_user, two_users, server_manager
):
    server = server_manager.create_server(test_user.id, "exact page")
    for index in range(2):
        server_manager.add_member(server.id, two_users[index].id)

    url = f"/api/v1/servers/{server.id}/members"
    # Three members exist: the owner and the two added above.
    full = test_client.get(url, params={"limit": 3}, headers=auth_headers).json()
    assert len(full["items"]) == 3
    assert full["has_more"] is False

    first = test_client.get(url, params={"limit": 2}, headers=auth_headers).json()
    assert len(first["items"]) == 2
    assert first["has_more"] is True

    # ``after`` is the member record id exposed as ``member_id`` (the keyset
    # column the roster query orders by), so the walk is duplicate-free.
    second = test_client.get(
        url,
        params={"limit": 2, "after": first["items"][-1]["member_id"]},
        headers=auth_headers,
    ).json()
    assert len(second["items"]) == 1
    assert second["has_more"] is False
    seen = [item["member_id"] for item in first["items"] + second["items"]]
    assert len(seen) == len(set(seen)) == 3
