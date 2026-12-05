"""PERF: convert-upload must not re-parse the invariant artifact size cap.

The cap comes from config and ``bounded_int`` is a pure function of that raw
value, so validating it on every request is wasted work. The parse is hoisted
behind a value-keyed cache; these scalar checks prove both the hoist and that
a changed config value is still parsed fresh (no behavioural staleness).

Run with: pytest -n 0 src/tests/artifacts/test_uploads_config_cap_hoist.py
"""

from __future__ import annotations

import pytest

from src.api.routes.artifacts.routes import uploads as upload_routes

pytestmark = [pytest.mark.unit]


def _counting_spy(monkeypatch):
    helper = upload_routes._bounded_max_artifact_size_mb
    helper.cache_clear()
    real = upload_routes.bounded_int
    calls = []

    def _spy(value, field, **kwargs):
        calls.append(value)
        return real(value, field, **kwargs)

    monkeypatch.setattr(upload_routes, "bounded_int", _spy)
    return helper, calls


def test_cap_is_parsed_once_per_distinct_config_value(monkeypatch):
    helper, calls = _counting_spy(monkeypatch)
    try:
        assert helper(200) == 200
        assert helper(200) == 200
        assert helper.cache_info().hits == 1
        assert calls == [200]

        assert helper(512) == 512
        assert calls == [200, 512]
    finally:
        helper.cache_clear()


def test_changed_config_value_is_reparsed_not_stale(monkeypatch):
    helper, calls = _counting_spy(monkeypatch)
    try:
        assert helper(200) == 200
        assert helper(777) == 777
        assert calls == [200, 777]
    finally:
        helper.cache_clear()


def test_convert_upload_enforces_hoisted_cap_scalar(monkeypatch):
    """The endpoint still enforces the cached cap with the same scalar output."""
    import asyncio
    from types import SimpleNamespace

    from fastapi import HTTPException

    helper = upload_routes._bounded_max_artifact_size_mb
    helper.cache_clear()
    monkeypatch.setattr(upload_routes, "require_user_token", lambda user: None)

    class _FakeDB:
        def fetch_one(self, sql, params=()):
            if "msg_attachments" in sql:
                return {
                    "id": 42,
                    "message_id": 10,
                    "size": 512 * 1024 * 1024 + 1,
                    "deleted": 0,
                }
            raise AssertionError(f"unexpected SQL: {sql}")

    monkeypatch.setattr(upload_routes.api, "get_db", lambda: _FakeDB())
    monkeypatch.setattr(
        upload_routes.config,
        "get",
        lambda key, default=None: {"artifacts": {"max_artifact_size_mb": 512}}.get(
            key, default
        ),
    )

    body = SimpleNamespace(
        attachment_id="42",
        conversation_id=None,
        channel_id=None,
        server_id=None,
        title=None,
    )
    user = SimpleNamespace(user_id=7, username="u", token_type="user")
    try:
        with pytest.raises(HTTPException) as exc:
            asyncio.run(upload_routes._convert_upload_impl(body, current_user=user))
        assert exc.value.status_code == 400
        assert (
            exc.value.detail["error"]["message"]
            == "Attachment exceeds maximum size of 512 MB"
        )
    finally:
        helper.cache_clear()
