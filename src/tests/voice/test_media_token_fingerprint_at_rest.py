"""Media-plane bearer tokens are persisted only as keyed fingerprints.

The shared ``_media_tokens`` registry used to key its entries by the raw
bearer token, copying the live secret into process-local introspection. The
canary below pins that the raw token is absent from the persisted entry while
verification, re-issuance and revocation keep working.
"""

import pytest

from src.core.voice import signaling
from src.core.voice.signaling.manager import connection_mixin

pytestmark = [pytest.mark.unit, pytest.mark.security]


@pytest.fixture
def ctx(server_with_voice):
    (
        _owner,
        member,
        _other,
        _server,
        voice_channel,
        _stage_channel,
        _servers,
        voice,
    ) = server_with_voice
    signaling.setup(voice_module=voice, events_module=None, sfu_backend="mediasoup")
    return {
        "manager": signaling._get_manager(),
        "user_id": member.id,
        "channel_id": voice_channel.id,
    }


def test_raw_media_token_absent_from_persisted_registry(ctx):
    uid, cid = ctx["user_id"], ctx["channel_id"]
    info = signaling.get_voice_server_info(uid, cid)
    token = info.token
    registry = ctx["manager"]._media_tokens
    fingerprint = connection_mixin._media_token_fingerprint(token)

    # Canary: the raw secret is nowhere in the persisted value.
    assert token not in registry
    assert token not in repr(registry)
    assert fingerprint in registry
    assert registry[fingerprint]["token_fingerprint"] == fingerprint

    # Verification is preserved.
    assert signaling.validate_media_token(token, uid, cid) is True

    # Re-issuance/rotation mints a distinct credential with its own fingerprint.
    rotated = signaling.get_voice_server_info(uid, cid)
    assert rotated.token != token
    rotated_fp = connection_mixin._media_token_fingerprint(rotated.token)
    assert rotated_fp in registry
    assert rotated.token not in registry

    # Revocation is preserved for the original credential only.
    assert signaling.revoke_media_token(token) is True
    assert fingerprint not in registry
    assert signaling.validate_media_token(token, uid, cid) is False
    assert signaling.validate_media_token(rotated.token, uid, cid) is True
