"""``GET /storage/files`` must not echo raw media-scan exception text.

A failed background malware scan persists ``str(e)`` (or raw scanner output)
into ``media_files.scan_result`` with ``scan_status = "error"``. That text can
carry an absolute filesystem path, a scanner URL/DSN, SQL fragments or
credential detail (CWE-209). The storage file-listing route returned every row
verbatim in a 200 body that the HTTP error middleware's 5xx sanitizer never
touches. Pin the boundary: a non-admin caller must never receive that raw
value, while CLEAN/INFECTED/SKIPPED metadata stays byte-for-byte intact.
"""

import asyncio
import inspect
from types import SimpleNamespace

import pytest

from src.api.routes import storage as storage_routes

pytestmark = [pytest.mark.unit, pytest.mark.security]

CANARY = (
    "OSError: [Errno 13] Permission denied: "
    "'/srv/plexichat/media/store/accounts.sqlite3' "
    "dsn=postgres://svc:Sup3rSecret@db.internal:5432/plexichat "
    "SELECT * FROM media_files WHERE uploaded_by = ?"
)
SAFE = "Scan unavailable"


def _token():
    return SimpleNamespace(token_type="user", user_id=42)


def _call(**kwargs):
    result = storage_routes.list_my_storage_files(**kwargs)
    if inspect.isawaitable(result):
        return asyncio.run(result)
    return result


class _ManagerWithError:
    def list_user_files(self, user_id, **kwargs):
        return {
            "files": [
                {
                    "id": "1",
                    "filename": "a.png",
                    "scan_status": "error",
                    "scan_result": CANARY,
                },
                {
                    "id": "2",
                    "filename": "b.png",
                    "scan_status": "infected",
                    "scan_result": "Eicar-Test-Signature",
                },
                {
                    "id": "3",
                    "filename": "c.png",
                    "scan_status": "clean",
                    "scan_result": None,
                },
            ],
            "limit": 50,
            "offset": 0,
        }


class _ManagerClean:
    def list_user_files(self, user_id, **kwargs):
        return {
            "files": [
                {
                    "id": "1",
                    "filename": "a.png",
                    "scan_status": "clean",
                    "scan_result": None,
                }
            ],
            "limit": 50,
            "offset": 0,
        }


def test_storage_files_does_not_echo_raw_scan_error(monkeypatch):
    monkeypatch.setattr(storage_routes, "get_manager", lambda: _ManagerWithError())
    payload = _call(current_user=_token())
    files = {row["id"]: row for row in payload["files"]}

    # Non-vacuous: the failing scan row was present in the response.
    assert files["1"]["scan_status"] == "error"
    assert files["1"]["scan_result"] != CANARY
    assert files["1"]["scan_result"] == SAFE

    rendered = str(payload)
    assert CANARY not in rendered
    assert "Sup3rSecret" not in rendered
    assert "accounts.sqlite3" not in rendered
    assert "SELECT * FROM media_files" not in rendered


def test_storage_files_preserves_non_error_rows(monkeypatch):
    monkeypatch.setattr(storage_routes, "get_manager", lambda: _ManagerWithError())
    payload = _call(current_user=_token())
    files = {row["id"]: row for row in payload["files"]}
    assert files["2"]["scan_result"] == "Eicar-Test-Signature"
    assert files["3"]["scan_result"] is None
    assert payload["limit"] == 50
    assert payload["offset"] == 0


def test_storage_files_shape_unchanged_without_error(monkeypatch):
    monkeypatch.setattr(storage_routes, "get_manager", lambda: _ManagerClean())
    payload = _call(current_user=_token())
    assert payload == {
        "files": [
            {
                "id": "1",
                "filename": "a.png",
                "scan_status": "clean",
                "scan_result": None,
            }
        ],
        "limit": 50,
        "offset": 0,
    }
