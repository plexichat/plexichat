"""Artifact HTML export derives the stored scribe document once per request.

``GET /api/v1/artifacts/{id}/export`` (the default ``html`` format) renders a
plexiscribe artifact twice from the *same* stored field:

* ``_artifact_export_text`` normalizes ``payload["document"]`` to build the
  readable text/bounded summary, and
* ``_artifact_export_html`` normalizes the identical JSON string again to
  build the downloaded HTML body.

Both derivations now share one per-request memo, so one export request pays a
single JSON parse of the stored document. Text extraction, sanitization and
the export envelope are unchanged.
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

DOCUMENT = json.dumps({"content_html": "<p>perf za26</p>"})


class _Artifact:
    title = "perf-za26"
    summary = None
    artifact_type = SimpleNamespace(value="plexiscribe")
    payload = {"document": DOCUMENT}


class _User:
    user_id = 42


def _run_html_export():
    """Run one export request, returning document-parse call count."""
    calls = []
    real_loads = ae.json.loads

    def counting_loads(value, *args, **kwargs):
        if isinstance(value, str) and value == DOCUMENT:
            calls.append(value)
        return real_loads(value, *args, **kwargs)

    artifact = _Artifact()
    manager = SimpleNamespace(get=lambda aid: artifact)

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
    assert b"perf za26" in body
    return calls


def test_html_export_parses_document_once():
    """One export request pays a single derivation of the stored document."""
    # Pre-fix: 2 (text projection + HTML projection both json.loads the blob).
    assert len(_run_html_export()) == 1


def test_separate_exports_do_not_share_derivation():
    """Nothing leaks across requests: two exports pay two derivations."""
    assert len(_run_html_export()) == 1
    assert len(_run_html_export()) == 1
