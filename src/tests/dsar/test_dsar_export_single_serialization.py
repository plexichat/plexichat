"""DSAR generation derives the JSON export envelope exactly once per request.

``assert_export_ready`` measured the byte quota by pretty-serializing a probe
envelope wrapping the *entire* collected payload, then
``ExportFormatGenerator.generate_json`` pretty-serialized the same payload
again to produce the stored artifact. A GDPR export collects every category
for a user (potentially many MB) and is now serialized twice on one generation
request, with the first full copy thrown away purely to recover a length.

The quota gate and the writer must share one derivation. This bounded-work
test counts whole-envelope ``json.dumps(..., indent=2)`` calls through a single
``generate_manual`` request and pins the count at one, while the stored
artifact still carries the correct subject/request envelope and size.
"""

from __future__ import annotations

import json
import uuid

import pytest

pytestmark = pytest.mark.integration


@pytest.fixture
def gen_env(db, auth_manager, pii_gen, tmp_path, monkeypatch):
    """One subject and one approved JSON export request."""
    from unittest.mock import patch
    from src.core.dsar import request_data_export, setup as dsar_setup
    from src.core.dsar.audit_log import DSARLog
    from src.core.dsar.manager import DSARManager
    from src.utils import encryption

    dsar_setup(db)
    monkeypatch.setattr(
        DSARManager,
        "_get_audit_log",
        lambda self: DSARLog(file_path=str(tmp_path / "za33-audit.jsonl")),
    )
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        subject = auth_manager.register(
            username=f"za33_{uuid.uuid4().hex[:10]}",
            email=pii_gen.email(),
            password="TestPass123!",
        )
    req = request_data_export(subject.id, format="json")
    db.execute(
        "UPDATE dsar_requests SET status = 'approved' WHERE id = ?", (req["id"],)
    )
    return db, subject, req["id"]


def test_generate_manual_serializes_export_envelope_once(gen_env, monkeypatch):
    db, subject, req_id = gen_env

    real_dumps = json.dumps
    envelopes = []

    def counting_dumps(obj, *args, **kwargs):
        # The artifact envelope is the only indent=2 dsar_json serialization
        # on this path; counting it bounds the whole-payload pretty-prints.
        if (
            isinstance(obj, dict)
            and obj.get("export_type") == "dsar_json"
            and kwargs.get("indent") == 2
        ):
            envelopes.append(obj)
        return real_dumps(obj, *args, **kwargs)

    monkeypatch.setattr(json, "dumps", counting_dumps)

    from src.core.dsar.manager import DSARManager

    result = DSARManager(db).generate_manual(req_id, admin_id=1)

    assert result is not None
    assert len(envelopes) == 1, (
        "generate_manual pretty-serialized the whole DSAR export envelope "
        f"{len(envelopes)} time(s); the quota gate and the writer must reuse "
        "one derivation"
    )
    envelope = envelopes[0]
    assert str(envelope["user_id"]) == str(subject.id)
    assert str(envelope["request_id"]) == str(req_id)
    assert envelope["export_version"] == "1.0"
    assert set(envelope["data"]) >= {"identity", "messages"}

    row = dict(db.fetch_one("SELECT * FROM dsar_requests WHERE id = ?", (req_id,)))
    assert row["status"] == "ready"
    # Scalar assertion: the stored artifact size is the length of that single
    # serialization, not of a second, separately derived copy.
    assert row["file_size_bytes"] == len(
        real_dumps(envelope, indent=2, default=str).encode("utf-8")
    )
