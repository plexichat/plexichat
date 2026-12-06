"""Voice media tokens must re-check LIVE ``voice.connect`` at redemption.

A media-plane bearer token is minted only after a live ``voice.connect``
permission check, but redemption (``validate_media_token``) checked only the
token's ownership binding and expiry. A member denied ``voice.connect`` (or
kicked from the server) after issuance could otherwise keep joining the SFU
room with the same token for its full 4-hour TTL. These regressions pin that a
revoked grant can no longer redeem, while a still-authorized member can.
"""

import pytest

from src.core.voice import signaling

pytestmark = [pytest.mark.unit, pytest.mark.security]


@pytest.fixture
def voice_ctx(server_with_voice):
    (
        owner,
        member,
        other,
        server,
        voice_channel,
        stage_channel,
        servers,
        voice,
    ) = server_with_voice
    signaling.setup(voice_module=voice, events_module=None, sfu_backend="mediasoup")
    return {
        "owner": owner,
        "member": member,
        "server": server,
        "channel": voice_channel,
        "servers": servers,
        "voice": voice,
        "manager": signaling._get_manager(),
    }


def _deny_connect(ctx):
    """Revoke voice.connect for everyone after the token has been issued."""
    everyone_role = next(
        role
        for role in ctx["servers"].get_roles(ctx["owner"].id, ctx["server"].id)
        if role.is_default
    )
    ctx["servers"].set_channel_override(
        ctx["owner"].id,
        ctx["channel"].id,
        "role",
        everyone_role.id,
        deny={"voice.connect": True},
    )


def test_media_token_redeem_rechecks_live_connect(voice_ctx):
    uid = voice_ctx["member"].id
    cid = voice_ctx["channel"].id
    info = signaling.get_voice_server_info(uid, cid)
    token = info.token

    # Sanity: a still-authorized member redeems normally.
    assert signaling.validate_media_token(token, uid, cid) is True

    # Revoke the live grant after issuance. Redemption must re-authorize
    # against current permissions instead of riding the snapshot taken when
    # the token was minted.
    _deny_connect(voice_ctx)
    assert signaling.validate_media_token(token, uid, cid) is False


def test_media_token_redeem_rechecks_live_connect_without_explicit_ids(voice_ctx):
    """The token's own bindings are authoritative for the live re-check."""
    uid = voice_ctx["member"].id
    cid = voice_ctx["channel"].id
    info = signaling.get_voice_server_info(uid, cid)
    token = info.token

    assert signaling.validate_media_token(token) is True
    _deny_connect(voice_ctx)
    # Even when the caller supplies no user/channel constraints, redemption
    # must re-check the grant bound inside the token and fail closed.
    assert signaling.validate_media_token(token) is False
