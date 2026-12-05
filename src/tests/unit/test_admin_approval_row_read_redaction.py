"""Regression: admin approval reads redact stored free text on read.

``_serialize_approval_row`` serves ``admin_approvals.action_details`` and
``admin_approvals.rejection_reason`` straight from storage.  Write-time
scrubbing can only protect rows written after it landed; an older row can still
carry a pasted credential.  The serializer must run ``redact_secrets`` over the
stored free text before it reaches any admin list/detail response.
"""

from __future__ import annotations

import inspect
import json

import pytest

from src.api.routes.admin import approvals

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is a shape redact_secrets' inline rule matches, so the fixture
# is genuinely leaky rather than relying on a bare random string.
_CANARY = f"please review password={_SECRET}"


def _row():
    return {
        "id": 1,
        "requested_by": 2,
        "action_type": "role.create",
        "target_type": "role",
        "target_id": 3,
        "action_details": _CANARY,
        "status": "approved",
        "required_approvals": 1,
        "current_approvals": 1,
        "approved_by": "[2]",
        "rejected_by": None,
        "rejection_reason": _CANARY,
        "expires_at": None,
        "created_at": 1700000000000,
        "updated_at": 1700000000000,
    }


def test_approval_row_redacts_stored_free_text():
    row = _row()
    # Non-vacuity: the fixture row really carries the canary in the exact
    # fields this serializer serves, in a form redact_secrets recognises.
    assert _SECRET in row["action_details"]
    assert _SECRET in row["rejection_reason"]

    result = approvals._serialize_approval_row(row)

    serialized = json.dumps(result)
    assert _SECRET not in serialized, serialized
    # Non-secret shape/values survive the scrub.
    assert result["id"] == "1"
    assert "please review" in result["action_details"]
    assert "please review" in result["rejection_reason"]


def test_serialize_approval_row_invokes_redaction():
    """Structural ratchet: a future writer must keep the read-time scrub."""
    source = inspect.getsource(approvals._serialize_approval_row)
    assert "redact_secrets" in source
