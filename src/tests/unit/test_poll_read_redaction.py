"""Regression: non-admin poll reads redact stored free text on read.

``GET /polls/{poll_id}`` and ``GET /polls/{poll_id}/results`` are regular
user-facing reads (no admin gate): any viewer of the backing channel may call
them.  Their serializers -- ``_poll_to_response`` and
``_results_to_response`` -- emitted the stored ``question`` and option
``text`` straight from the database.  Write-time UI validation strips markup
and controls but happily accepts ``key=value`` text, so a credential pasted
into an older row reached the reader verbatim.  Pin read-time
``redact_secrets`` on both fields so a canary secret never leaks through
either poll read surface.
"""

from __future__ import annotations

import inspect
import json
from types import SimpleNamespace

import pytest

from src.api.routes import polls

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
_CANARY_Q = f"favourite endpoint? password={_SECRET}"
_CANARY_O = f"option note token={_SECRET}"


def _option(oid, text):
    return SimpleNamespace(
        id=oid, poll_id=100, text=text, position=oid, vote_count=0
    )


def _poll():
    return SimpleNamespace(
        id=100,
        message_id=200,
        question=_CANARY_Q,
        created_by=1,
        created_at=1,
        ends_at=None,
        ended_at=None,
        allow_multiple_choice=False,
        results_visibility="always",
        options=[_option(1, _CANARY_O), _option(2, "ordinary option")],
        total_votes=0,
        is_ended=False,
    )


def _results():
    return SimpleNamespace(
        poll=_poll(),
        options=[_option(1, _CANARY_O), _option(2, "ordinary option")],
        total_votes=0,
        user_voted=False,
        user_votes=[],
    )


def _dump(model):
    return json.dumps(model.model_dump(mode="json"), sort_keys=True)


def test_poll_detail_read_redacts_stored_secrets_at_read_time():
    # Non-vacuity: the row really carries the canary in the two free-text
    # columns this read serves, in a form redact_secrets recognises.
    assert _SECRET in _poll().question
    assert _SECRET in _poll().options[0].text

    resp = polls._poll_to_response(_poll())
    blob = _dump(resp)
    assert _SECRET not in blob, blob
    assert "REDACTED" in blob, blob
    assert resp.question != _CANARY_Q
    assert "favourite endpoint?" in resp.question
    assert resp.options[0].text != _CANARY_O
    # Non-secret text survives unchanged.
    assert resp.options[1].text == "ordinary option"


def test_poll_results_read_redacts_stored_secrets_at_read_time():
    resp = polls._results_to_response(_results())
    blob = _dump(resp)
    assert _SECRET not in blob, blob
    assert "REDACTED" in blob, blob
    assert resp.poll.question != _CANARY_Q
    assert resp.options[0].text != _CANARY_O
    assert resp.options[1].text == "ordinary option"


def test_poll_serializers_route_through_redact_secrets():
    """Structural ratchet: both serializers keep scrubbing the free text."""
    detail = inspect.getsource(polls._poll_to_response)
    results = inspect.getsource(polls._results_to_response)
    assert "redact_secrets(poll.question)" in detail
    assert "redact_secrets(opt.text)" in detail
    assert "redact_secrets(opt.text)" in results
