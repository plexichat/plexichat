"""Bot credentials must not replace the owner's PlexiSum workbook file.

``files.upload_file`` publishes a replacement ``.plexisum`` blob for a
workbook -- an owner-scoped, human-only WRITE. Every sibling owner-scoped
route in this feature rejects bot tokens up front with ``require_user_token``:

* ``files.download_file`` / ``files.export_csv`` / ``files.import_csv``
* ``xlsx.export_xlsx`` / ``xlsx.import_xlsx``

``upload_file`` was missed. A bot token's ``user_id`` is its human owner (the
bot's own account id lives in ``account_id``), so the manager's owner check
alone passes for the bot and the file replacement lands in the owner's private
workbook. The gate must run at the HTTP boundary, before the manager call.
"""

import asyncio
import base64
import inspect

import pytest
from fastapi import HTTPException

import src.api.routes.suite.sum as sum_pkg
from src.api.middleware.authentication import TokenInfo
from src.api.routes.suite.sum import files as files_route
from src.api.schemas.sum import SumWorkbookUploadRequest
from src.core.auth.models import AccountType
from src.core.suite.sum.manager import SumPermissionError

pytestmark = [pytest.mark.unit, pytest.mark.security]

_OWNER_ID = 100
_BOT_ID = 500
_WORKBOOK_ID = 1
_REPLACEMENT = base64.b64encode(b"PXSM-forged-workbook-bytes").decode("ascii")


def _token(uid, *, bot=False):
    return TokenInfo(
        valid=True,
        token_type="bot" if bot else "user",
        account_id=_BOT_ID if bot else uid,
        user_id=uid,
        session_id=None,
        permissions={},
        rate_limit_tier="bot" if bot else "standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.BOT if bot else AccountType.USER,
    )


class _FakeManager:
    """Owner-scoped manager: only the real owner's user_id may write.

    Records every accepted replacement so each test proves the write actually
    landed (rather than merely relying on an exception not being raised).
    """

    def __init__(self):
        self.replacements = []

    def upload_file(self, user_id, workbook_id, data, base_revision=None, body=None):
        if int(user_id) != _OWNER_ID:
            raise SumPermissionError("not the workbook owner")
        self.replacements.append((int(user_id), int(workbook_id), bytes(data)))
        return {
            "workbook_id": str(workbook_id),
            "revision": 1,
            "size": len(data),
            "checksum": "abc123",
        }


@pytest.fixture
def manager(monkeypatch):
    fake = _FakeManager()
    monkeypatch.setattr(sum_pkg, "_manager", lambda: fake)
    return fake


def _call(method, **kwargs):
    result = method(**kwargs)
    if inspect.isawaitable(result):
        return asyncio.run(result)
    return result


def _body():
    return SumWorkbookUploadRequest(content=_REPLACEMENT, base_revision=0)


class _FakeRequest:
    """Minimal request double exposing only ``body()`` (no ``stream``).

    The route reads the raw body incrementally via ``read_body_capped``; the
    no-``stream`` fallback returns ``body()`` verbatim, which is all the test
    needs to drive the real handler.
    """

    def __init__(self, body_bytes):
        self._body_bytes = body_bytes
        self.headers = {}

    async def body(self):
        return self._body_bytes


def _request(body_model):
    return _FakeRequest(body_model.model_dump_json().encode("utf-8"))


def test_owner_user_token_can_replace_file(manager):
    """Non-vacuous: the human owner genuinely lands a file replacement."""
    result = _call(
        files_route.upload_file,
        workbook_id=str(_WORKBOOK_ID),
        request=_request(_body()),
        current_user=_token(_OWNER_ID),
    )
    assert result.revision == 1
    assert len(manager.replacements) == 1
    assert manager.replacements[0][0] == _OWNER_ID
    assert manager.replacements[0][2] == b"PXSM-forged-workbook-bytes"


def test_other_user_cannot_replace_owner_file(manager):
    """A different human user is denied and never reaches the replacement."""
    with pytest.raises((HTTPException, SumPermissionError)):
        _call(
            files_route.upload_file,
            workbook_id=str(_WORKBOOK_ID),
            request=_request(_body()),
            current_user=_token(_OWNER_ID + 1),
        )
    assert manager.replacements == []


def test_bot_token_cannot_replace_owner_file(manager):
    """A bot shares the owner's user_id but must be refused before the write."""
    bot = _token(_OWNER_ID, bot=True)
    with pytest.raises(HTTPException) as exc:
        _call(
            files_route.upload_file,
            workbook_id=str(_WORKBOOK_ID),
            request=_request(_body()),
            current_user=bot,
        )
    assert exc.value.status_code == 403
    # The write must never reach the manager -- the gate is fail-closed.
    assert manager.replacements == [], "bot token replaced the owner's workbook file"
