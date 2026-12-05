"""Approval-binding ids must pass the strict ASCII snowflake gate.

``require_approved_request`` pins a single-use destructive-operation approval
to an exact ``(target_id, acting_admin_id)`` pair.  Those ids are normalised by
``_coerce_bound_id``, which accepted a decimal *string* via ``str.isdigit()``
and then called bare ``int()`` on it.  ``isdigit()`` is true for non-ASCII
decimal homoglyphs, and ``int()`` maps them onto the ASCII value a route-level
``parse_id`` gate would never accept (``"٤٢"`` -> 42, ``"１２"`` -> 12).  A
directly constructed ``target_context`` (an internal caller, not the validated
HTTP path) could therefore spend an approval granted for one object on a
different one -- the laundered id reached the ``admin_approvals`` SELECT and
the atomic consume, i.e. an authorization decision for a destructive write.

The tests are non-vacuous: the positive controls prove the coercion helper and
the gated call both reach their real sinks with a genuine id, and every hostile
homoglyph must be refused with no approval query running at all.
"""

import pytest
from fastapi import HTTPException

import src.api as api_module
from src.api.routes.admin import utils as admin_utils

pytestmark = [pytest.mark.security, pytest.mark.unit]

# Unicode decimal homoglyphs for ordinary snowflakes. ``str.isdigit()`` accepts
# all of these; ``int()`` silently reinterprets each as a different ASCII id.
HOMOGLYPHS = [
    "٤٢",  # Arabic-Indic digits -> 42
    "１２",  # fullwidth digits -> 12
    "١٢٣",  # Arabic-Indic digits -> 123
    "1٠0",  # mixed ASCII + homoglyph -> 100
]


# --- the coercion helper itself ------------------------------------------------


def test_ascii_decimal_string_and_int_still_coerce():
    """Positive control: valid ids are unchanged by the strict gate."""
    assert admin_utils._coerce_bound_id("42") == 42
    assert admin_utils._coerce_bound_id(42) == 42
    assert admin_utils._coerce_bound_id(None) is None


@pytest.mark.parametrize("bad", HOMOGLYPHS)
def test_coerce_bound_id_rejects_unicode_digit_homoglyphs(bad):
    """Before the fix this returned a different integer id instead of raising."""
    with pytest.raises(ValueError):
        admin_utils._coerce_bound_id(bad)


# --- the approval decision the helper feeds -----------------------------------


class _Cursor:
    rowcount = 1


class _RecordingDB:
    """Records approval SQL so a hostile id's blast radius can be proven."""

    def __init__(self):
        self.queries = []

    def fetch_one(self, sql, params=()):
        self.queries.append((" ".join(sql.split()), tuple(params)))
        return {"admin_count": 2, "approval_id": 7}

    def execute(self, sql, params=()):
        self.queries.append((" ".join(sql.split()), tuple(params)))
        return _Cursor()


def _patch_gate(monkeypatch, db):
    monkeypatch.setattr(api_module, "get_db", lambda: db)
    monkeypatch.setattr(
        admin_utils.config,
        "get",
        lambda key, default=None: (
            {"approval_workflows": {"single_admin_bypass": False}}
            if key == "admin_ui"
            else default
        ),
    )


def test_real_ascii_target_id_reaches_the_approval_query(monkeypatch):
    """Positive control: a genuine id binds the approval and consumes it."""
    db = _RecordingDB()
    _patch_gate(monkeypatch, db)
    assert admin_utils.require_approved_request("users.delete", ("42", 100)) == 7
    assert db.queries, "gate never reached the approval query"
    assert 42 in db.queries[0][1]


@pytest.mark.parametrize("bad", HOMOGLYPHS)
def test_homoglyph_target_id_cannot_bind_an_approval(monkeypatch, bad):
    """Before the fix the laundered id bound/consumed the approval with no 403."""
    db = _RecordingDB()
    _patch_gate(monkeypatch, db)
    with pytest.raises(HTTPException) as exc:
        admin_utils.require_approved_request("users.delete", (bad, 100))
    assert exc.value.status_code == 403
    assert not db.queries, "a hostile id must be refused before any approval query"
