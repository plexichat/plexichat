"""Regression: non-admin thread reads redact stored free text on read.

``GET /channels/{channel_id}/threads``, ``GET /threads/{thread_id}`` and
``GET /users/@me/threads`` are regular user-facing reads (no admin gate):
any member who can view the backing channel may call them.  Their shared
serializer ``_thread_to_response`` emitted the stored ``name`` straight from
the database.  Write-time UI validation strips markup/control characters but
happily accepts ``key=value`` text, so a credential pasted into a thread name
reached the reader verbatim.  Pin read-time ``redact_secrets`` on that field so
a canary secret never leaks through any thread read surface.
"""

from __future__ import annotations

import inspect
import json
from types import SimpleNamespace

import pytest

from src.api.routes import threads

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
_CANARY_NAME = f"Q3 triage password={_SECRET}"


def _thread():
    return SimpleNamespace(
        id=100,
        channel_id=200,
        server_id=300,
        owner_id=1,
        name=_CANARY_NAME,
        thread_type="public",
        state="open",
        parent_message_id=None,
        auto_archive_duration=1440,
        message_count=0,
        member_count=1,
        created_at=1,
        archived_at=None,
        last_message_at=None,
        locked=False,
    )


def _dump(model):
    return json.dumps(model.model_dump(mode="json"), sort_keys=True)


def test_thread_name_read_redacts_stored_secret_at_read_time():
    # Non-vacuity: the row really carries the canary in the free-text column
    # this read serves, in a form redact_secrets recognises.
    assert _SECRET in _thread().name
    resp = threads._thread_to_response(_thread())
    blob = _dump(resp)
    assert _SECRET not in blob, blob
    assert "REDACTED" in blob, blob
    assert resp.name != _CANARY_NAME
    assert "Q3 triage" in resp.name


def test_thread_serializer_routes_name_through_redact_secrets():
    """Structural ratchet: the serializer keeps scrubbing the thread name."""
    src = inspect.getsource(threads._thread_to_response)
    assert "redact_secrets(thread.name)" in src
