"""Pin: JSON request bodies are depth-bounded *before* any decoder runs.

A deeply nested JSON document can be tiny in bytes (``[`` * 60000 is ~60 KiB)
yet drive CPython's ``json`` scanner into a ``RecursionError``. Byte caps alone
do not help, and validating the decoded object's shape happens too late. The
app's ``JSONDepthGuardMiddleware`` must reject such a body with 413 before
FastAPI/Pydantic parse it, on a public (unauthenticated) endpoint.
"""

from __future__ import annotations

import pytest

from src.api.json_depth_guard import (
    MAX_JSON_NESTING_DEPTH,
    JSONTooDeep,
    scan_json_depth,
)

PUBLIC_JSON_ENDPOINT = "/api/v1/auth/login"


def _deep_body(depth: int) -> bytes:
    return ('{"payload":' + "[" * depth + "0" + "]" * depth + "}").encode()


# --- unit: the scanner itself ------------------------------------------------


def test_scanner_accepts_shallow_and_boundary_depth():
    scan_json_depth(b'{"a": [1, {"b": 2}]}')
    at_limit = (
        "[" * MAX_JSON_NESTING_DEPTH + "0" + "]" * MAX_JSON_NESTING_DEPTH
    ).encode()
    scan_json_depth(at_limit)


def test_scanner_rejects_one_past_the_limit():
    over = (
        "[" * (MAX_JSON_NESTING_DEPTH + 1) + "0" + "]" * (MAX_JSON_NESTING_DEPTH + 1)
    ).encode()
    with pytest.raises(JSONTooDeep):
        scan_json_depth(over)


def test_scanner_ignores_brackets_inside_strings_and_escapes():
    # The cheap upper-bound trips, but the precise scan must not count the
    # brackets that live inside the string (including an escaped quote).
    payload = ('{"s": "' + "[" * 500 + '\\"not a close ' + "]" * 500 + '"}').encode()
    scan_json_depth(payload)


# --- integration: public endpoint, real middleware stack --------------------


def test_deeply_nested_json_is_rejected_before_parse(test_client):
    # ~120 KiB: far below the 10 MiB raw-byte cap, so only the depth guard
    # (not MaxBodySizeMiddleware) can be responsible for this rejection.
    response = test_client.post(
        PUBLIC_JSON_ENDPOINT,
        content=_deep_body(60_000),
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413, response.text[:200]
    error = response.json()["error"]
    assert error["code"] == 413
    assert "nesting" in error["message"].lower()
    assert error["max_depth"] == MAX_JSON_NESTING_DEPTH


def test_guard_does_not_reject_normal_json(test_client):
    # Non-vacuous control: a normal body reaches the endpoint, which answers
    # 401 for bad credentials -- not the guard's 413.
    response = test_client.post(
        PUBLIC_JSON_ENDPOINT,
        json={"username": "nobody", "password": "wrong"},
    )
    assert response.status_code != 413, response.text[:200]
    assert response.status_code in (400, 401)
