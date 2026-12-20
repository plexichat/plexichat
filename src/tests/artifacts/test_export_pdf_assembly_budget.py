"""Regression: the PDF exporter must bound the document it assembles in memory.

``reportlab`` keeps every page in memory and writes the file in one go on
``save()``, so a newline-heavy text becomes tens of thousands of page objects
while the DEFLATE'd PDF stays small -- the route's post-render byte gate can
never see that amplification. The renderer charges a conservative per-line cost
against the same export budget and fails closed with 413 while drawing.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import HTTPException
from fastapi.responses import StreamingResponse

from src.api.middleware.authentication import TokenInfo
import src.api.routes.artifacts.routes.exports as exports
from src.core.artifacts.export import security as export_security


class _Artifact:
    id = 123
    conversation_id = 456
    server_id = None
    author_id = 789
    title = "doc"
    summary = "sum"
    artifact_type = SimpleNamespace(value="plexiscript")
    payload = {"content": "x" * 200}


class _Manager:
    def __init__(self, artifact):
        self.artifact = artifact

    def get(self, aid):
        return self.artifact


def _patch(monkeypatch, artifact):
    monkeypatch.setattr(exports, "_get_manager", lambda: _Manager(artifact))
    monkeypatch.setattr(exports, "_require_artifact_capability", lambda *_: None)
    monkeypatch.setattr(exports, "_authorize_scope", lambda *a, **k: None)


def _call(export_format="pdf"):
    return asyncio.run(
        exports._export_artifact_impl(
            "123",
            export_format=export_format,
            current_user=cast(TokenInfo, SimpleNamespace(user_id=1)),
        )
    )


async def _collect(response):
    chunks = []
    async for chunk in response.body_iterator:
        chunks.append(chunk)
    return chunks


def test_live_pdf_export_bounds_the_in_memory_document(monkeypatch):
    """Assembly must fail closed even when the compressed PDF fits the budget.

    5000 blank lines assemble roughly 800 KB of reportlab page structures
    (about 80 pages) while the DEFLATE'd PDF stays around 55 KB, so the
    post-render byte check alone would let the whole document be built.
    """
    monkeypatch.setattr(export_security, "MAX_EXPORT_BYTES", 100_000)
    artifact = _Artifact()
    artifact.payload = {"content": "\n" * 5_000}
    _patch(monkeypatch, artifact)

    with pytest.raises(HTTPException) as exc:
        _call(export_format="pdf")
    assert exc.value.status_code == 413


def test_live_pdf_export_still_renders_within_the_budget(monkeypatch):
    """The budget must not reject an ordinary document."""
    monkeypatch.setattr(export_security, "MAX_EXPORT_BYTES", 100_000)
    artifact = _Artifact()
    artifact.payload = {"content": "hello\nworld"}
    _patch(monkeypatch, artifact)

    response = _call(export_format="pdf")
    assert isinstance(response, StreamingResponse)
    assert response.media_type == "application/pdf"
    assert b"".join(asyncio.run(_collect(response))).startswith(b"%PDF")
