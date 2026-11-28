"""A refused artifact validation must leave a bounded, secret-safe audit line.

``validation.py`` rejected malformed snowflake ids, path-traversal export
format values and disallowed formats with a bare HTTPException(400) and no
operator trail, while the success paths write forced audit rows. Each refusal
now emits one fixed-reason line through the existing safe-log helper; no
submitted id, format, title or path is ever included.

Run with::

    pytest -n 0 src/tests/security/test_artifacts_validation_rejection_audit.py
"""

import pytest
from fastapi import HTTPException

from src.api.routes.artifacts import validation as mod

pytestmark = pytest.mark.unit


class _FakeLogger:
    def __init__(self):
        self.warnings = []

    def warning(self, msg, *a, **k):
        self.warnings.append(str(msg))


@pytest.fixture
def audit(monkeypatch):
    fake = _FakeLogger()
    monkeypatch.setattr(mod, "logger", fake)
    return fake


def _reason_lines(fake):
    return [w for w in fake.warnings if "artifact.validation.rejected" in w]


def test_path_traversal_format_rejection_is_audited_without_raw_input(audit):
    raw = "../../etc/passwd"
    with pytest.raises(HTTPException) as e:
        mod.validate_export_format(raw)
    assert e.value.status_code == 400
    lines = _reason_lines(audit)
    assert len(lines) == 1
    assert "unsupported_export_format" in lines[0]
    assert "etc" not in lines[0]
    assert "passwd" not in lines[0]
    assert ".." not in lines[0]


def test_disallowed_format_rejection_is_audited(audit):
    with pytest.raises(HTTPException) as e:
        mod.validate_export_format("exe")
    assert e.value.status_code == 400
    lines = _reason_lines(audit)
    assert len(lines) == 1
    assert "unsupported_export_format" in lines[0]


def test_oversized_id_rejection_is_audited_without_raw_input(audit):
    raw = "9" * 80
    with pytest.raises(HTTPException) as e:
        mod.parse_snowflake_id(raw, "artifact ID")
    assert e.value.status_code == 400
    lines = _reason_lines(audit)
    assert len(lines) == 1
    assert "invalid_snowflake_id" in lines[0]
    assert raw not in lines[0]


def test_safe_download_filename_rejected_format_is_audited(audit):
    with pytest.raises(HTTPException):
        mod.safe_download_filename("../../etc/passwd\r\nX: y", "exe")
    lines = _reason_lines(audit)
    assert len(lines) == 1
    assert "unsupported_export_format" in lines[0]


def test_audit_sink_failure_does_not_change_rejection(monkeypatch):
    class _Broken:
        def warning(self, *a, **k):
            raise RuntimeError("sink down")

    monkeypatch.setattr(mod, "logger", _Broken())
    with pytest.raises(HTTPException) as e:
        mod.validate_export_format("exe")
    assert e.value.status_code == 400
