"""PERF: an SDP offer is parsed once even on the transport-fallback path.

When the SFU cannot negotiate the client's offer itself (out-of-band
backends such as mediasoup/janus), ``_get_sfu_answer`` builds the answer from
the transport's ICE/DTLS parameters in ``_build_sdp_from_transport``. That
helper used to call ``parse_sdp`` on the offer again just to read its media
sections, although ``handle_sdp_offer_async`` had already validated -- and
therefore parsed -- the very same offer. ``set_bitrate`` only rewrites ``b=``
and ``a=fmtp`` lines, so the media sections are unchanged and the validated
parse is now threaded through: one full SDP parse per negotiation instead of
two.

Assertions are on parse counts and scalar results only -- no timing
benchmark.
"""

from __future__ import annotations

import asyncio

import pytest

from src.core.voice import signaling
from src.core.voice.signaling import sdp as sdp_module
from src.core.voice.signaling.sdp import SDPType, validate_sdp
from src.core.voice.signaling.sfu.base import SFUTransport, TransportDirection

# The media-level ``c=`` line makes ``set_bitrate`` insert a ``b=AS:`` line,
# so the offer handed to the SFU genuinely differs from the validated one.
SAMPLE_SDP_OFFER = (
    "v=0\r\n"
    "o=- 1 2 IN IP4 127.0.0.1\r\n"
    "s=-\r\n"
    "t=0 0\r\n"
    "a=ice-ufrag:clientufrag\r\n"
    "a=ice-pwd:clientpasswordclientpassword\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
    "c=IN IP4 0.0.0.0\r\n"
    "a=mid:0\r\n"
    "a=rtcp-mux\r\n"
    "a=sendrecv\r\n"
    "a=rtpmap:111 opus/48000/2\r\n"
)

_SESSION_ID = "a" * 32


def _transport() -> SFUTransport:
    return SFUTransport(
        id="transport-1",
        direction=TransportDirection.SEND,
        ice_parameters={
            "usernameFragment": "srvufrag",
            "password": "srv-password-0123456789",
        },
        ice_candidates=[
            {
                "foundation": "1",
                "component": 1,
                "protocol": "udp",
                "priority": 1,
                "ip": "1.1.1.1",
                "port": 5000,
                "type": "host",
            }
        ],
        dtls_parameters={
            "role": "auto",
            "fingerprints": [
                {
                    "algorithm": "sha-256",
                    "value": (
                        "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:"
                        "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
                    ),
                }
            ],
        },
    )


class _TransportOnlySfu:
    """apply_remote_offer cannot negotiate; create_transport has real params."""

    def __init__(self, transport: SFUTransport):
        self._transport = transport

    async def join_room(self, room_id, peer_id):
        return {"routerRtpCapabilities": {}}

    async def complete_join(self, *args, **kwargs):
        return True

    async def apply_remote_offer(self, room_id, peer_id, offer_sdp):
        return {}

    async def create_transport(self, room_id, peer_id, direction):
        return self._transport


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


@pytest.fixture
def counted_parses(monkeypatch):
    """Record every SDP string the parser is asked to parse."""
    seen = []
    real_parse = sdp_module.SDPParser.parse

    def counting_parse(self, sdp_text):
        seen.append(sdp_text)
        return real_parse(self, sdp_text)

    monkeypatch.setattr(sdp_module.SDPParser, "parse", counting_parse)
    return seen


def test_fallback_offer_is_parsed_once(counted_parses, wired):
    manager, _owner, member1, channel = wired
    manager._sfu = _TransportOnlySfu(_transport())

    answer = asyncio.run(
        manager.handle_sdp_offer_async(member1.id, channel.id, SAMPLE_SDP_OFFER)
    )

    assert answer.sdp_type == SDPType.ANSWER
    assert "a=ice-ufrag:srvufrag" in answer.sdp
    # The offer (raw or bitrate-munged) must be parsed exactly once, by
    # validate_sdp. The answer is a different payload and is not counted.
    offer_parses = [text for text in counted_parses if "clientufrag" in text]
    assert len(offer_parses) == 1, (
        f"the offer was parsed {len(offer_parses)} times on the fallback path"
    )


def test_build_from_transport_reuses_parsed_offer(counted_parses, wired):
    manager, *_ = wired
    parsed = validate_sdp(SAMPLE_SDP_OFFER, SDPType.OFFER)
    counted_parses.clear()

    answer = manager._build_sdp_from_transport(
        SAMPLE_SDP_OFFER, _transport(), _SESSION_ID, parsed_offer=parsed
    )

    assert counted_parses == []
    assert "a=ice-ufrag:srvufrag" in answer


def test_build_from_transport_still_parses_without_a_parsed_offer(
    counted_parses, wired
):
    manager, *_ = wired

    manager._build_sdp_from_transport(SAMPLE_SDP_OFFER, _transport(), _SESSION_ID)

    assert counted_parses == [SAMPLE_SDP_OFFER]


def test_answer_is_identical_with_or_without_parsed_offer(wired):
    manager, *_ = wired
    parsed = validate_sdp(SAMPLE_SDP_OFFER, SDPType.OFFER)

    from_parse = manager._build_sdp_from_transport(
        SAMPLE_SDP_OFFER, _transport(), _SESSION_ID
    )
    from_reused = manager._build_sdp_from_transport(
        SAMPLE_SDP_OFFER, _transport(), _SESSION_ID, parsed_offer=parsed
    )

    assert from_reused == from_parse
