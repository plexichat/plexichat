"""Soundboard playback must not be driven by a bot token.

A bot token's ``TokenInfo.user_id`` is its *human owner* (the bot's own id is
in ``account_id``). ``play_sound`` passes ``current_user.user_id`` into
``get_sound`` (the can-use/membership lookup for playback) and into the core
``play_sound`` write, which records that id as the player and applies the
per-user cooldown. Without an explicit ``require_user_token`` gate, a
narrow-scope bot credential therefore plays sounds in voice channels under
its owner's identity and permissions, and burns the owner's cooldown --
actions its own configured scope never granted.

Every sibling mutating handler in ``routes/soundboard.py`` (upload, update,
delete, set-permission; see ``test_soundboard_management_bot_token_guard``)
already rejects bot credentials for exactly this owner-identity confusion.
Playback was the sole remaining mutating handler in the module without the
gate.

The runtime tests below are non-vacuous: before the guard was added the bot
token reached the backend soundboard lookup and these tests failed; the
control test proves the sentinel still fires for a real user token. Run
with::

    pytest src/tests/security/test_soundboard_play_bot_token_guard.py -q -n 0
"""

import asyncio
import inspect

import pytest
from fastapi import HTTPException

from src.api.middleware.authentication import TokenInfo
from src.api.routes import soundboard as soundboard_routes
from src.api.schemas.common import SnowflakeID
from src.api.schemas.soundboard import SoundPlayRequest
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.unit, pytest.mark.security]


def _token(user_id, *, token_type="user", account_id=None):
    return TokenInfo(
        valid=True,
        token_type=token_type,
        account_id=SnowflakeID(str(account_id if account_id is not None else user_id)),
        user_id=SnowflakeID(str(user_id)),
        session_id=None,
        permissions={"messages.send": True},
        rate_limit_tier="bot" if token_type == "bot" else "standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.BOT if token_type == "bot" else AccountType.USER,
    )


def _call_play(current_user):
    result = soundboard_routes.play_sound(
        server_id="42",
        sound_id="7",
        body=SoundPlayRequest(channel_id=SnowflakeID("99")),
        current_user=current_user,
    )
    if inspect.isawaitable(result):
        return asyncio.run(result)
    return result


# Bot 500 is owned by user 100. Without the guard the handler resolves the
# owner's identity (user 100) and wields whatever playback authority that
# owner has.
_BOT = _token(100, token_type="bot", account_id=500)
_USER = _token(100, token_type="user")


class _ReachedBackend(BaseException):
    """Sentinel raised by a patched backend to stop the handler right there.

    Derives from ``BaseException`` so a handler's broad ``except Exception``
    cannot turn a proven backend lookup into a generic 500.
    """


@pytest.fixture
def backend_sentinel(monkeypatch):
    """Record and stop the handler the moment it reaches the backend."""

    def _unexpected(*args, **kwargs):
        raise _ReachedBackend()

    monkeypatch.setattr(soundboard_routes.api, "get_soundboard", _unexpected)
    monkeypatch.setattr(soundboard_routes.api, "get_servers", _unexpected)
    return _unexpected


def test_bot_token_refused_before_backend_lookup(backend_sentinel):
    with pytest.raises(HTTPException) as exc:
        _call_play(_BOT)
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403


def test_user_token_passes_the_identity_gate(backend_sentinel):
    """Control: a human session is not rejected by the identity gate."""
    with pytest.raises(_ReachedBackend):
        _call_play(_USER)


def test_handler_source_calls_require_user_token():
    """Static guard so a future edit cannot silently drop the runtime check."""
    assert "require_user_token(current_user)" in inspect.getsource(
        soundboard_routes.play_sound
    )
