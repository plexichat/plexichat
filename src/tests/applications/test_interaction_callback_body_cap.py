"""The interaction callback raw-body cap must bind before JSON decoding.

``POST /applications/interactions/{token}/callback`` is anonymous (the token in
the path is the only credential) and rate-limited per client IP. It declared
``data: Dict[str, Any]`` as a FastAPI body parameter, so the framework called
``request.json()`` and built the whole Python object graph before the route's
``MAX_CALLBACK_DATA_LENGTH`` check in ``_validate_interaction_callback_data``
could reject it. The bounded raw-body dependency must return 413 first.
"""

from __future__ import annotations

import pytest

ENDPOINT = "/api/v1/applications/interactions/tok/callback"
pytestmark = pytest.mark.unit


def _callback(content: str) -> dict:
    return {"application_id": "1", "type": 1, "data": {"content": content}}


def test_oversized_callback_body_is_413_before_parse(test_client):
    # 2 MiB is far above the route's own 64 KiB ceiling but comfortably below
    # the global 10 MiB middleware cap, so only the endpoint guard can stop it.
    body = _callback("A" * (2 * 1024 * 1024))
    response = test_client.post(ENDPOINT, json=body)
    assert response.status_code == 413, response.text[:200]
    assert response.json()["error"]["code"] == 413


def test_normal_callback_body_is_not_413(test_client):
    response = test_client.post(ENDPOINT, json=_callback("hello"))
    assert response.status_code != 413, response.text[:200]
