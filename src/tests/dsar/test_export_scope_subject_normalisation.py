"""``verify_export_scope`` must judge the subject by canonical identity.

Row ownership fields were already normalised (``_candidate_subject_ids``
accepts int / integral-float / digit-string encodings and excludes bool),
but the requesting subject, the export envelope, and the identity row were
compared raw: ``data.get("user_id") != user_id``, ``id not in (None,
user_id)``, and ``user_id not in owners``. That left three holes in this
post-filter gate, the mirror image of the voice-call LIKE fix:

* bool aliasing -- ``True`` compared equal to user 1, so a bool subject
  (or a bool envelope/identity id) was accepted for user 1's export;
* empty subject -- ``""`` passed vacuously over rows carrying no
  recognised owner field, so an empty-needle subject shipped unchecked;
* string/float subjects -- ``"5"`` was falsely rejected against its own
  int-coded envelope/identity/rows, even though collectors legitimately
  match such a subject (cf. the voice-call normalisation): the row
  encodings were canonicalised, the subject was not.

Canonicalise the subject (and envelope/identity) through the same helper
as row owners, and fail closed when no canonical id exists.
"""

from __future__ import annotations

import pytest


def _verify():
    from src.core.dsar.privacy import ExportScopeViolation, verify_export_scope

    return ExportScopeViolation, verify_export_scope


def _export(envelope_id, identity_id=5, rows=None):
    data = {"user_id": envelope_id, "rows": rows or [{"author_id": 5}]}
    if identity_id is not None:
        data["identity"] = {"id": identity_id}
    return data


@pytest.mark.parametrize("subject", [5, 5.0, "5", " 5 ", "+5"])
def test_int_like_subject_matches_int_coded_rows(subject):
    _, verify_export_scope = _verify()

    verify_export_scope(_export(5), subject)


@pytest.mark.parametrize("coded_id", [5, 5.0, "5", " 5 "])
def test_int_subject_matches_coded_envelope_and_identity(coded_id):
    _, verify_export_scope = _verify()

    verify_export_scope(_export(coded_id, identity_id=coded_id), 5)


@pytest.mark.parametrize("subject", [True, False])
def test_bool_subject_never_aliases_user_one(subject):
    ExportScopeViolation, verify_export_scope = _verify()

    # User 1's envelope/rows must not satisfy a True (or False) subject.
    with pytest.raises(ExportScopeViolation):
        verify_export_scope(_export(1, identity_id=1, rows=[{"user_id": 1}]), subject)


@pytest.mark.parametrize("coded_id", [True, False])
def test_bool_envelope_or_identity_id_is_rejected(coded_id):
    ExportScopeViolation, verify_export_scope = _verify()

    with pytest.raises(ExportScopeViolation):
        verify_export_scope(_export(coded_id, identity_id=1), 1)
    with pytest.raises(ExportScopeViolation):
        verify_export_scope(_export(1, identity_id=coded_id), 1)


@pytest.mark.parametrize("subject", ["", "   ", None, 5.5, "abc"])
def test_subject_without_canonical_id_fails_closed(subject):
    ExportScopeViolation, verify_export_scope = _verify()

    # Even with no owner-bearing rows, an empty/invalid subject must not
    # pass the gate vacuously.
    with pytest.raises(ExportScopeViolation):
        verify_export_scope({"user_id": subject, "rows": [{"content": "x"}]}, subject)


@pytest.mark.parametrize("subject", ["²", "٥", "５"])
def test_non_ascii_digit_subject_has_no_canonical_id(subject):
    ExportScopeViolation, verify_export_scope = _verify()

    # ``str.isdigit`` accepts non-ASCII digits the voice collector (which
    # requires ASCII) treats as literal strings: "²" made ``int()`` raise
    # a raw ValueError here, and "٥"/"５" silently canonicalised to 5 -- a
    # subject no collector query can match. Fail closed like every other
    # non-canonical subject instead.
    with pytest.raises(ExportScopeViolation):
        verify_export_scope(_export(5), subject)


@pytest.mark.parametrize("foreign_id", [6, 6.0, "6", " 6 "])
def test_foreign_row_still_rejected_for_string_subject(foreign_id):
    ExportScopeViolation, verify_export_scope = _verify()

    with pytest.raises(ExportScopeViolation):
        verify_export_scope(_export("5", rows=[{"author_id": foreign_id}]), "5")
