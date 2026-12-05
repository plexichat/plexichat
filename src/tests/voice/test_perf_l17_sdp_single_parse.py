"""PERF-L17: an SDP offer is parsed once for validation + media inspection.

``handle_sdp_offer_async`` used to validate the offer (which parses it) and
then immediately call ``parse_sdp(sdp)`` again just to inspect its media
sections. The validator now returns the parsed structure so the second full
parse is eliminated.
"""

from __future__ import annotations

import asyncio

import pytest

from src.core.voice import signaling
from src.core.voice.signaling import sdp as sdp_module
from src.core.voice.signaling.sdp import SDPType, validate_sdp

SAMPLE_SDP_OFFER = (
    "v=0\r\n"
    "o=- 1 2 IN IP4 127.0.0.1\r\n"
    "s=-\r\n"
    "t=0 0\r\n"
    "a=ice-ufrag:clientufrag\r\n"
    "a=ice-pwd:clientpasswordclientpassword\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
    "a=mid:0\r\n"
    "a=rtcp-mux\r\n"
    "a=sendrecv\r\n"
    "a=rtpmap:111 opus/48000/2\r\n"
)

# Distinct from the offer so the answer validation parse is not miscounted.
ANSWER_SDP = SAMPLE_SDP_OFFER.replace("clientufrag", "serverufrag")


class _AiortcLikeSfu:
    """apply_remote_offer returns a real local description (no fallback)."""

    def __init__(self, answer: str):
        self._answer = answer

    async def join_room(self, room_id, peer_id):
        return {"routerRtpCapabilities": {}}

    async def complete_join(self, *args, **kwargs):
        return True

    async def apply_remote_offer(self, room_id, peer_id, offer_sdp):
        return {"sdp": self._answer}


@pytest.fixture
def wired(server_with_voice):
    (
        owner,
        member1,
        member2,
        server,
        voice_channel,
        stage_channel,
        servers,
        voice,
    ) = server_with_voice
    signaling.setup(voice_module=voice, events_module=None, sfu_backend="mediasoup")
    manager = signaling._get_manager()
    try:
        yield manager, owner, member1, voice_channel
    finally:
        try:
            asyncio.run(manager.close())
        except (OSError, RuntimeError):
            pass
        signaling._manager = None
        signaling._setup_complete = False


def test_validate_sdp_returns_parsed_structure():
    parsed = validate_sdp(SAMPLE_SDP_OFFER, SDPType.OFFER)
    assert parsed["version"] == 0
    assert [m["type"] for m in parsed["media"]] == ["audio"]


def test_offer_is_parsed_once_before_sfu(monkeypatch, wired):
    manager, _owner, member1, channel = wired
    manager._sfu = _AiortcLikeSfu(ANSWER_SDP)

    real_parse = sdp_module.SDPParser.parse
    parsed_inputs = []

    def counting_parse(self, sdp_text):
        parsed_inputs.append(sdp_text)
        return real_parse(self, sdp_text)

    monkeypatch.setattr(sdp_module.SDPParser, "parse", counting_parse)

    answer = asyncio.run(
        manager.handle_sdp_offer_async(member1.id, channel.id, SAMPLE_SDP_OFFER)
    )

    assert answer.sdp_type == SDPType.ANSWER
    assert answer.sdp == ANSWER_SDP
    # validate_sdp parses the offer once; the old media-inspection parse_sdp
    # made this two. The answer is a different string, so it is not counted.
    assert sum(1 for text in parsed_inputs if text == SAMPLE_SDP_OFFER) == 1
