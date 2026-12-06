"""Pin: JSON request bodies are breadth-bounded *before* any decoder runs.

``JSONDepthGuardMiddleware`` bounds nesting depth, and ``MaxBodySizeMiddleware``
bounds raw bytes, but a flat object with hundreds of thousands of keys is a
different structural-abuse vector: a few megabytes of ``"k":0,`` make the C
``json`` scanner allocate hundreds of thousands of dict entries before any
route-level validation runs. The pre-parse scan must reject such a body with
413, on a public (unauthenticated) endpoint.
"""

from __future__ import annotations

import pytest

from src.api.json_depth_guard import (
    MAX_JSON_CONTAINER_ENTRIES,
    JSONTooWide,
    scan_json_depth,
)

PUBLIC_JSON_ENDPOINT = "/api/v1/auth/login"


def _wide_body(keys: int) -> bytes:
    # One flat object: no depth vector at all, only entry count.
    return ("{" + ",".join(f'"k{i}":0' for i in range(keys)) + "}").encode()


# --- unit: the scanner itself ------------------------------------------------


def test_scanner_accepts_boundary_entry_count():
    scan_json_depth(_wide_body(MAX_JSON_CONTAINER_ENTRIES))


def test_scanner_rejects_one_past_the_entry_limit():
    with pytest.raises(JSONTooWide):
        scan_json_depth(_wide_body(MAX_JSON_CONTAINER_ENTRIES + 1))


def test_scanner_ignores_commas_and_braces_inside_strings():
    # A single long string with many commas/braces is one entry, not thousands.
    payload = ('{"s": "' + ",".join("[" * 8 for _ in range(20_000)) + '"}').encode()
    scan_json_depth(payload)


# --- integration: public endpoint, real middleware stack --------------------


def test_wide_json_is_rejected_before_parse(test_client):
    # ~2.5 MiB: well below the 10 MiB raw-byte cap and completely flat, so
    # neither MaxBodySizeMiddleware nor the depth ceiling can be responsible.
    response = test_client.post(
        PUBLIC_JSON_ENDPOINT,
        content=_wide_body(200_000),
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413, response.text[:200]
    error = response.json()["error"]
    assert error["code"] == 413
    assert "entries" in error["message"].lower()
    assert error["max_entries"] == MAX_JSON_CONTAINER_ENTRIES


def test_guard_does_not_reject_normal_json(test_client):
    # Non-vacuous control: a normal body reaches the endpoint, which answers
    # 401 for bad credentials -- not the guard's 413.
    response = test_client.post(
        PUBLIC_JSON_ENDPOINT,
        json={"username": "nobody", "password": "wrong"},
    )
    assert response.status_code != 413, response.text[:200]
    assert response.status_code in (400, 401)
