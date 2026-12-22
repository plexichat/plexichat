"""Denial-mapping parity on id-bearing mutation routes.

A missing object and a foreign existing object must produce the same
403/404 denial (and body), never a 500: the status code must not act as an
existence oracle for ids the caller does not own. Backend HTTPExceptions
(including explicit 404s) must also be re-raised instead of being swallowed
by a broad ``except Exception`` that rewrites them as 500.

Covers pins (pin/unpin), read receipts (ack, last-read, mark-unread) and
sticker deletion.
"""

import pytest
from fastapi import HTTPException

import src.api as api_module
from src.api.routes.messages.pins import pin_message, unpin_message
from src.api.routes.messages.read_receipts import (
    acknowledge_messages,
    get_last_read,
    mark_unread,
)
from src.api.routes.stickers import delete_sticker
from src.core.auth.models import AccountType, TokenInfo
from src.core.stickers.models import PackType, StickerFormat

# In the accepted snowflake range, absent from the test database.
MISSING_ID = 123456789012345678


def _token(uid, name):
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=uid,
        user_id=uid,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username=name,
        account_type=AccountType.USER,
    )


async def _status(coro):
    """Run a route coroutine and return its HTTP status (200 on success)."""
    try:
        await coro
        return 200
    except HTTPException as exc:
        return exc.status_code


async def _denial(coro):
    """Return the HTTPException a route raises."""
    with pytest.raises(HTTPException) as excinfo:
        await coro
    return excinfo.value


@pytest.fixture
def id_env(
    db,
    two_users,
    messaging_manager,
    server_manager,
    sticker_manager,
    monkeypatch,
):
    """Owner A with a private channel/message/sticker; outsider B."""
    owner, outsider = two_users
    server = server_manager.create_server(owner.id, f"denial-{id(server_manager)}")
    channel = server_manager.create_channel(owner.id, server.id, "secret", "text")
    message = messaging_manager.send_message(
        owner.id, channel.conversation_id, "top secret"
    )
    pack = sticker_manager.create_pack(
        owner.id, "Denial Pack", pack_type=PackType.PERSONAL
    )
    sticker = sticker_manager.add_sticker(
        owner.id, pack.id, "wave", StickerFormat.PNG, "https://x/y.png", 10
    )

    import src.core.messaging as messaging_module
    import src.core.stickers as stickers_module

    # Wire the module-level facades the routes import directly, exactly as
    # api.setup() does in production.
    monkeypatch.setattr(messaging_module, "_manager", messaging_manager)
    monkeypatch.setattr(messaging_module, "_setup_complete", True)
    monkeypatch.setattr(stickers_module, "_manager", sticker_manager)
    monkeypatch.setattr(stickers_module, "_setup_complete", True)
    monkeypatch.setattr(api_module, "_messaging", messaging_manager)
    monkeypatch.setattr(api_module, "_servers", server_manager)
    monkeypatch.setattr(api_module, "_db", db)
    monkeypatch.setattr(api_module, "_stickers", stickers_module)

    return {
        "owner": owner,
        "outsider": outsider,
        "channel": channel,
        "message": message,
        "sticker": sticker,
        "messaging": messaging_manager,
        "stickers": stickers_module,
    }


@pytest.mark.asyncio
async def test_pin_unpin_missing_and_foreign_denials_match(id_env):
    token = _token(id_env["outsider"].id, "outsider")
    foreign_channel = str(id_env["channel"].id)
    foreign_message = str(id_env["message"].id)
    missing = str(MISSING_ID)

    for route in (pin_message, unpin_message):
        foreign = await _denial(route(foreign_channel, foreign_message, token))
        missing_channel = await _denial(route(missing, foreign_message, token))
        missing_message = await _denial(route(foreign_channel, missing, token))
        assert foreign.status_code == missing_channel.status_code == 404
        assert foreign.status_code == missing_message.status_code == 404


@pytest.mark.asyncio
async def test_ack_missing_and_foreign_denials_match(id_env):
    token = _token(id_env["outsider"].id, "outsider")
    foreign = await _denial(
        acknowledge_messages(str(id_env["channel"].id), None, token)
    )
    missing = await _denial(acknowledge_messages(str(MISSING_ID), None, token))
    assert foreign.status_code == missing.status_code == 404
    assert foreign.detail == missing.detail


@pytest.mark.asyncio
async def test_last_read_missing_and_foreign_denials_match(id_env):
    token = _token(id_env["outsider"].id, "outsider")
    foreign = await _denial(get_last_read(str(id_env["channel"].id), token))
    missing = await _denial(get_last_read(str(MISSING_ID), token))
    assert foreign.status_code == missing.status_code == 404
    assert foreign.detail == missing.detail


@pytest.mark.asyncio
async def test_mark_unread_missing_and_foreign_denials_match(id_env):
    token = _token(id_env["outsider"].id, "outsider")
    foreign = await _denial(mark_unread(str(id_env["channel"].id), None, token))
    missing = await _denial(mark_unread(str(MISSING_ID), None, token))
    assert foreign.status_code == missing.status_code == 404
    assert foreign.detail == missing.detail


@pytest.mark.asyncio
async def test_sticker_delete_missing_and_foreign_denials_match(id_env):
    token = _token(id_env["outsider"].id, "outsider")
    foreign = await _denial(delete_sticker(str(id_env["sticker"].id), token))
    missing = await _denial(delete_sticker(str(MISSING_ID), token))
    assert foreign.status_code == missing.status_code == 404
    assert foreign.detail == missing.detail


@pytest.mark.asyncio
async def test_last_read_backend_http_exception_is_reraised(id_env, monkeypatch):
    token = _token(id_env["outsider"].id, "outsider")

    def _raise(*_args, **_kwargs):
        raise HTTPException(status_code=409, detail="conflict")

    monkeypatch.setattr(id_env["messaging"], "get_last_read", _raise)
    # A missing id reaches the messaging layer (an existing foreign channel
    # is stopped earlier by the channel-view gate), which is where the
    # swallowed-HTTPException bug lived.
    denied = await _denial(get_last_read(str(MISSING_ID), token))
    assert denied.status_code == 409


@pytest.mark.asyncio
async def test_mark_unread_backend_http_exception_is_reraised(id_env, monkeypatch):
    token = _token(id_env["outsider"].id, "outsider")

    def _raise(*_args, **_kwargs):
        raise HTTPException(status_code=409, detail="conflict")

    monkeypatch.setattr(id_env["messaging"], "mark_unread", _raise)
    denied = await _denial(mark_unread(str(MISSING_ID), None, token))
    assert denied.status_code == 409


@pytest.mark.asyncio
async def test_sticker_delete_backend_http_exception_is_reraised(id_env, monkeypatch):
    token = _token(id_env["outsider"].id, "outsider")

    def _raise(*_args, **_kwargs):
        raise HTTPException(status_code=418, detail="teapot")

    monkeypatch.setattr(id_env["stickers"], "get_sticker", _raise)
    denied = await _denial(delete_sticker(str(id_env["sticker"].id), token))
    assert denied.status_code == 418


@pytest.mark.asyncio
async def test_last_read_genuine_error_stays_500(id_env, monkeypatch):
    token = _token(id_env["outsider"].id, "outsider")

    def _raise(*_args, **_kwargs):
        raise RuntimeError("storage unavailable")

    monkeypatch.setattr(id_env["messaging"], "get_last_read", _raise)
    denied = await _denial(get_last_read(str(MISSING_ID), token))
    assert denied.status_code == 500


@pytest.mark.asyncio
async def test_sticker_delete_genuine_error_stays_500(id_env, monkeypatch):
    token = _token(id_env["outsider"].id, "outsider")

    def _raise(*_args, **_kwargs):
        raise RuntimeError("storage unavailable")

    monkeypatch.setattr(id_env["stickers"], "get_sticker", _raise)
    denied = await _denial(delete_sticker(str(id_env["sticker"].id), token))
    assert denied.status_code == 500
