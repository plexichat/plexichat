"""Transcript-export failures must not echo raw DB exception text.

The export service's broad ``except Exception`` puts ``str(e)`` into the
result's ``error`` field, and the route copied it verbatim into both the
create and status responses. A driver error there embeds SQL text, table
names, a DSN or a filesystem path (CWE-209). The detail belongs in the
server log only; clients get a stable, non-sensitive value.
"""

import asyncio
from types import SimpleNamespace

import pytest

import src.api as api
import src.api.routes.messages.export as export_route
import src.core.messaging.services.export as export_service
from src.api.middleware.authentication import TokenInfo
from src.api.schemas.messages import TranscriptExportRequest, TranscriptExportResponse
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.unit, pytest.mark.security]

CANARY = (
    "SELECT * FROM messages WHERE id = ? "
    "/srv/plexichat/internal/db.sqlite3 "
    "postgresql://svc:Sup3rSecret@db.internal/plexichat"
)
SAFE = "Export failed"


def _token():
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=7,
        user_id=7,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username="u",
        account_type=AccountType.USER,
    )


class _Channel:
    channel_type = "text"
    transcript_export_enabled = True
    server_id = 1
    conversation_id = 99


class _Servers:
    def get_channel(self, cid, uid):
        return _Channel()

    def get_permissions(self, uid, sid):
        return {"messages.export_transcript": True}


class _DB:
    def close(self):
        pass


def _failed_result(export_id):
    return {
        "export_id": export_id,
        "status": "failed",
        "message_count": 0,
        "file_url": None,
        "expires_at": None,
        "error": f"DB failure: {CANARY}",
    }


@pytest.fixture
def wired(monkeypatch):
    monkeypatch.setattr(api, "get_messaging", lambda: SimpleNamespace())
    monkeypatch.setattr(api, "get_servers", lambda: _Servers())
    monkeypatch.setattr(api, "get_db", lambda: _DB())
    monkeypatch.setattr(
        export_service.TranscriptExportService,
        "request_export",
        lambda self, *a, **k: _failed_result("export_test"),
    )
    monkeypatch.setattr(
        export_service.TranscriptExportService,
        "get_export_status",
        lambda self, export_id: {
            **_failed_result(export_id),
            "user_id": "7",
        },
    )


def test_export_create_does_not_echo_raw_db_exception(wired):
    resp = asyncio.run(
        export_route.request_transcript_export(
            "99", TranscriptExportRequest(), _token()
        )
    )
    assert isinstance(resp, TranscriptExportResponse)
    assert resp.status == "failed"
    # Scalar assertion: stable, non-sensitive client value only.
    assert resp.error == SAFE
    assert CANARY not in str(resp.model_dump())


def test_export_status_does_not_echo_raw_db_exception(wired):
    resp = asyncio.run(
        export_route.get_export_status("99", "export_test", _token())
    )
    assert resp.status == "failed"
    assert resp.error == SAFE
    assert CANARY not in str(resp.model_dump())
