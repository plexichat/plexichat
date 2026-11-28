"""Artifact exports must leave an attributable privileged-action audit row.

The export handler materialised an artifact's full content into a downloadable
file without recording who exported it or which artifact/format was taken, so
a privileged reader could walk sensitive transcripts with no attributable row
in the audit trail. A successful export now emits ``log_admin_mutation`` with
the server-authenticated actor and the exported artifact; a refused export
emits none.

Run with::

    pytest -n 0 -q src/tests/security/test_artifact_export_privileged_audit.py
"""

import asyncio
import inspect
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.responses import StreamingResponse

import src.api.routes.artifacts.routes.exports as routes

pytestmark = pytest.mark.unit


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
    def get(self, aid):
        return _Artifact()


def _patch(monkeypatch, authorize=None):
    monkeypatch.setattr(routes, "_get_manager", lambda: _Manager())
    monkeypatch.setattr(routes, "_require_artifact_capability", lambda *_: None)
    monkeypatch.setattr(routes, "_authorize_scope", authorize or (lambda *a, **k: None))


def _call(**kwargs):
    result = routes._export_artifact_impl(**kwargs)
    return asyncio.run(result) if inspect.isawaitable(result) else result


def test_successful_export_is_audited_with_actor_and_artifact(monkeypatch):
    seen = []
    monkeypatch.setattr(
        routes,
        "log_admin_mutation",
        lambda *a, **kw: seen.append((a, kw)) or True,
    )
    _patch(monkeypatch)

    response = _call(
        artifact_id="123",
        export_format="txt",
        current_user=SimpleNamespace(user_id=100),
        request=None,
    )

    assert isinstance(response, StreamingResponse)
    assert len(seen) == 1, "a successful export must reach the audit sink"
    args, kwargs = seen[0]
    assert args[0] is None                  # request passed through
    assert args[1] == 100                   # server-authenticated actor (int)
    assert args[2] == "artifact.export"
    assert args[3] == "artifact"
    assert args[4] == 123                   # exported artifact id
    assert kwargs["details"]["format"] == "txt"


def test_refused_export_is_not_audited(monkeypatch):
    seen = []
    monkeypatch.setattr(
        routes,
        "log_admin_mutation",
        lambda *a, **kw: seen.append((a, kw)) or True,
    )

    def deny(*a, **k):
        raise HTTPException(status_code=403, detail="denied")

    _patch(monkeypatch, authorize=deny)

    with pytest.raises(HTTPException) as exc:
        _call(
            artifact_id="123",
            export_format="txt",
            current_user=SimpleNamespace(user_id=100),
            request=None,
        )
    assert exc.value.status_code == 403
    assert seen == [], "a refused export must not be recorded as a success"
