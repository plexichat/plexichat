"""Bulk-settings failure reasons must not echo raw exception text (CWE-209).

``failures`` is a 200 body returned straight to the caller: the HTTP error
middleware never sees it. A caught settings exception carrying an internal
detail must therefore be projected to a stable per-class message; the detail
belongs in the server log only.
"""

import asyncio
import inspect
from types import SimpleNamespace

import src.api as api
from src.api.middleware.authentication import TokenInfo
from src.api.routes.settings import bulk_update_settings
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType
from src.core.settings.exceptions import SettingsLimitExceeded

_SECRET = "/srv/plexichat/internal/store/accounts.sqlite3: SettingsLimitExceeded"


def _token(user_id=100):
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=SnowflakeID(str(user_id)),
        user_id=SnowflakeID(str(user_id)),
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


class _FailingSettings:
    def get_config(self):
        return SimpleNamespace(max_bulk_entries=100, max_bulk_payload_bytes=100000)

    def set_many(self, uid, items):
        raise SettingsLimitExceeded(_SECRET)


def test_bulk_settings_failure_does_not_echo_raw_exception(monkeypatch):
    monkeypatch.setattr(api, "get_settings", lambda: _FailingSettings())
    monkeypatch.setattr(api, "get_presence", lambda: None)
    result = bulk_update_settings(body={"alpha": "v"}, current_user=_token())
    if inspect.isawaitable(result):
        result = asyncio.run(result)
    failures = result.failures
    assert failures == {"alpha": "Settings limit exceeded"}
    assert _SECRET not in str(failures)
    assert "Internal" not in str(failures)
