"""SEC-255 canary: icon-deletion failures must not echo exception internals.

``delete_server_icon`` logged the failure server-side but built the client-facing
500 ``detail`` from ``f"Deletion failed: {str(e)}"``. An ``OSError`` there carries
an absolute filesystem path (spool dir, missing icon store, ...), so the caller
received internal paths -- CWE-209. Its sibling handlers in the same function
log the detail with ``exc_info`` and return a generic message. The canary is a
fresh random internal path per run and fails on the unfixed tree.

The installed FastAPI cannot register one unrelated route that uses a
``Request | None`` annotation, so importing ``src.api`` fails at collection.
Load the real avatar routes module with lightweight parent packages pointing at
the real source tree (the SEC-243 pattern); the module under test is the real
file and its exception handler is exercised directly.
"""

import importlib
import sys
import types
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException

_ROOT = Path(__file__).resolve().parents[3]

_STUBBED: list[str] = []
for _name, _path in (
    ("src", _ROOT / "src"),
    ("src.api", _ROOT / "src" / "api"),
    ("src.api.routes", _ROOT / "src" / "api" / "routes"),
    ("src.api.routes.avatars", _ROOT / "src" / "api" / "routes" / "avatars"),
    ("src.api.routes.users", _ROOT / "src" / "api" / "routes" / "users"),
):
    if _name not in sys.modules:
        _mod = types.ModuleType(_name)
        _mod.__path__ = [str(_path)]
        sys.modules[_name] = _mod
        _STUBBED.append(_name)

avatar_routes = importlib.import_module("src.api.routes.avatars.routes")
api = sys.modules["src.api"]

# Pytest imports every collected module before any test runs, so the stubs above
# (and the routes module imported through them) would otherwise shadow the real
# packages for every later test in this worker: ``from .avatars import router``
# then fails with "cannot import name 'router' ... (unknown location)" in the
# shared ``test_client`` fixture. Drop the stub packages only: the real
# ``...avatars.routes`` module object imported through them stays cached so the
# app and every later test keep patching the same object (a second import would
# leave a handler bound to the first copy).
for _name in reversed(_STUBBED):
    sys.modules.pop(_name, None)
_STUBBED.clear()

pytestmark = [pytest.mark.security, pytest.mark.unit]

_CANARY = "/srv/plexichat/internal/sec255/" + uuid.uuid4().hex + "/store.sqlite3"


@pytest.mark.asyncio
async def test_delete_server_icon_failure_does_not_echo_exception(monkeypatch):
    avatars = MagicMock()
    avatars.delete_server_icon.side_effect = OSError(
        f"[Errno 13] Permission denied: '{_CANARY}'"
    )
    servers = MagicMock()
    servers.get_server.return_value = SimpleNamespace(owner_id=7)

    monkeypatch.setattr(api, "get_avatars", lambda: avatars, raising=False)
    monkeypatch.setattr(api, "get_servers", lambda: servers, raising=False)

    with pytest.raises(HTTPException) as exc_info:
        await avatar_routes.delete_server_icon(
            server_id="123456789",
            current_user=SimpleNamespace(user_id=7),
        )

    exc = exc_info.value
    assert exc.status_code == 500
    message = exc.detail["error"]["message"]
    assert _CANARY not in message, "internal filesystem path leaked to client"
    assert "Permission denied" not in message
    assert message == "Internal server error"
