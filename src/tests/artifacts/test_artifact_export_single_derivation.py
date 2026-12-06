"""Artifact HTML export derives each stored payload field once per request.

The export route derives the same stored field twice for an ``html`` download:
``_artifact_export_text`` builds the readable text and ``_artifact_export_html``
renders the download document from that identical field. Both now share one
per-request memo, so one export pays a single JSON parse. The rendered bytes
are unchanged.
"""

import asyncio
import json
from types import SimpleNamespace
from unittest import mock

import pytest

from src.api.routes import artifacts_export as ae
from src.api.routes.artifacts.routes import exports as exports_mod
from src.core.database.cache.request_local import (
    clear_request_cache,
    request_cache_scope,
)

pytestmark = [pytest.mark.unit, pytest.mark.security]

DOCUMENT = json.dumps({"content_html": "<p>perf-za192</p>"})
EXPECTED = (
    "<!DOCTYPE html><html><head><meta charset='utf-8'>"
    "<title>perf-za192</title></head>"
    "<body><h1>perf-za192</h1><p>perf-za192</p></body></html>"
).encode("utf-8")


class _Artifact:
    title = "perf-za192"
    summary = None
    artifact_type = SimpleNamespace(value="plexiscribe")
    payload = {"document": DOCUMENT}


class _User:
    user_id = 42


def _run_html_export():
    """Run one export request; return (parse count, response bytes)."""
    calls = []
    real_loads = ae.json.loads

    def counting_loads(value, *args, **kwargs):
        if isinstance(value, str) and value == DOCUMENT:
            calls.append(value)
        return real_loads(value, *args, **kwargs)

    manager = SimpleNamespace(get=lambda aid: _Artifact())

    async def drive():
        response = await exports_mod._export_artifact_impl("123", "html", _User())
        return b"".join([chunk async for chunk in response.body_iterator])

    with (
        mock.patch.object(exports_mod, "parse_artifact_id", lambda s: 123),
        mock.patch.object(exports_mod, "validate_export_format", lambda s: s),
        mock.patch.object(exports_mod, "_get_manager", lambda: manager),
        mock.patch.object(exports_mod, "authorize_artifact_access", lambda **k: None),
        mock.patch.object(
            exports_mod, "_require_artifact_capability", lambda *a, **k: None
        ),
        mock.patch.object(exports_mod, "_authorize_scope", lambda *a, **k: None),
        mock.patch.object(ae.json, "loads", counting_loads),
        request_cache_scope(),
    ):
        clear_request_cache()
        body = asyncio.run(drive())
    return len(calls), body


def test_html_export_parses_document_once_and_bytes_unchanged():
    """One export request pays a single derivation; output bytes are identical."""
    count, body = _run_html_export()
    # Pre-fix: 2 (text projection + HTML projection both json.loads the blob).
    assert count == 1
    assert body == EXPECTED


def test_html_export_derivation_does_not_leak_across_requests():
    """Nothing leaks between requests: each export pays its own derivation."""
    first_count, first_body = _run_html_export()
    second_count, second_body = _run_html_export()
    assert first_count == 1
    assert second_count == 1
    assert first_body == second_body == EXPECTED
