"""
Janus SFU adapter - Integration with Janus WebRTC Gateway.

Makes actual HTTP requests to the Janus API.
"""

import asyncio
import os
import secrets
import time
from typing import Dict, List, Optional, Any

import httpx

import utils.config as config
import utils.logger as logger

from src.utils.security import DiscardingCookieJar

from ..exceptions import SFUConnectionError, SFUTimeoutError
from .paths import resolve_recording_dir, safe_filename_component, stable_numeric_id
from .base import (
    SFUAdapter,
    SFUTransport,
    RoomInfo,
    TransportDirection,
    MediaKind,
    AcousticDefenseConfig,
    SFUProducer,
    SFUConsumer,
)
from .quality import QualityReporter, parse_quality_metrics


class JanusAdapter(SFUAdapter):
    """
    Adapter for Janus WebRTC Gateway.

    Uses the Janus REST API with the VideoRoom plugin for SFU functionality.
    """

    def __init__(
        self,
        api_url: str,
        timeout: int = 10,
        api_secret: str = "",
        acoustic_defense: Optional[AcousticDefenseConfig] = None,
    ):
        """
        Initialize the Janus adapter.

        Args:
            api_url: Base URL of the Janus API
            timeout: Request timeout in seconds
            api_secret: Optional API secret for authentication
            acoustic_defense: Optional acoustic eavesdropping defense configuration
        """
        self._api_url = api_url.rstrip("/")
        self._timeout = timeout
        self._api_secret = api_secret
        self._session: Optional[httpx.AsyncClient] = None
        self._closed = False
        self._session_id = None  # Latest created session id (fixation tracking)
        self._janus_sessions: Dict[str, int] = {}  # room_id -> session_id
        self._janus_handles: Dict[
            str, Dict[str, int]
        ] = {}  # room_id -> {peer_id -> handle_id}
        self._producer_kinds: Dict[str, MediaKind] = {}  # producer_id -> MediaKind
        self._producer_peers: Dict[str, str] = {}  # producer_id -> peer_id
        self._janus_recordings: Dict[
            str, Dict[str, Any]
        ] = {}  # room_id -> recording info
        self._janus_recording_roots: Dict[str, str] = {}
        self._quality_reporter: Optional[QualityReporter] = None
        self._acoustic_defense = acoustic_defense

    def _acoustic_defense_to_dict(self) -> Dict[str, Any]:
        if not self._acoustic_defense or not self._acoustic_defense.enabled:
            return {}
        return {
            "enabled": self._acoustic_defense.enabled,
            "jitter_ms_min": self._acoustic_defense.jitter_ms_min,
            "jitter_ms_max": self._acoustic_defense.jitter_ms_max,
            "spectral_masking": self._acoustic_defense.spectral_masking,
            "spectral_mask_noise_db": self._acoustic_defense.spectral_mask_noise_db,
            "spectral_mask_low_hz": self._acoustic_defense.spectral_mask_low_hz,
            "spectral_mask_high_hz": self._acoustic_defense.spectral_mask_high_hz,
            "vad_gating": self._acoustic_defense.vad_gating,
            "vad_speech_threshold": self._acoustic_defense.vad_speech_threshold,
            "vad_silence_frames": self._acoustic_defense.vad_silence_frames,
            "transient_shaving": self._acoustic_defense.transient_shaving,
            "transient_attack_ms": self._acoustic_defense.transient_attack_ms,
            "transient_release_ms": self._acoustic_defense.transient_release_ms,
            "transient_ratio": self._acoustic_defense.transient_ratio,
        }

    async def _get_session(self) -> httpx.AsyncClient:
        """Get or create the HTTP client used for the Janus REST API."""
        if getattr(self, "_closed", False):
            # close() dropped the client (``_session is None``); without
            # this latch the lazy-create branch would resurrect a fresh
            # HTTP session on an adapter operators believe is shut down.
            # Reopening builds a new adapter.
            raise RuntimeError("Janus adapter is closed")
        if self._session is None:
            # Discarding cookie jar: this pooled client serves every room
            # for the adapter's lifetime, each request carrying the Janus
            # ``apisecret`` in its JSON body. The Janus REST API is a
            # machine API that never uses cookies, so a Set-Cookie planted
            # in one response must not persist and replay on later
            # requests below the body/header gates.
            self._session = httpx.AsyncClient(
                timeout=self._timeout, cookies=DiscardingCookieJar()
            )
        return self._session

    def _generate_transaction(self) -> str:
        """Generate a unique transaction ID."""
        return secrets.token_hex(12)

    async def _request(
        self,
        endpoint: str,
        data: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Make an HTTP request to the Janus API.

        Args:
            endpoint: API endpoint
            data: Request body data

        Returns:
            Response JSON
        """
        session = await self._get_session()
        url = f"{self._api_url}{endpoint}"

        # Add transaction ID
        data["transaction"] = self._generate_transaction()

        # Add API secret if configured
        if self._api_secret:
            data["apisecret"] = self._api_secret

        try:
            response = await session.post(
                url,
                json=data,
                headers={"Content-Type": "application/json"},
            )
            result = response.json()

            if result.get("janus") == "error":
                error = result.get("error", {})
                raise SFUConnectionError(
                    f"Janus error: {error.get('reason', 'Unknown')}",
                    backend="janus",
                    url=url,
                )

            return result

        except (asyncio.TimeoutError, httpx.TimeoutException):
            raise SFUTimeoutError(
                "Janus request timed out",
                operation=endpoint,
                timeout_ms=self._timeout * 1000,
            )
        except Exception as e:
            if isinstance(e, (SFUConnectionError, SFUTimeoutError)):
                raise
            raise SFUConnectionError(
                f"Janus connection failed: {e}", backend="janus", url=url
            )

    async def _create_janus_session(self) -> int:
        """Create a Janus session."""
        result = await self._request("", {"janus": "create"})
        session_id = result["data"]["id"]
        self._session_id = session_id
        return session_id

    async def _attach_plugin(
        self, session_id: int, plugin: str = "janus.plugin.videoroom"
    ) -> int:
        """Attach to a Janus plugin."""
        result = await self._request(
            f"/{session_id}",
            {
                "janus": "attach",
                "plugin": plugin,
            },
        )
        return result["data"]["id"]

    async def _send_message(
        self,
        session_id: int,
        handle_id: int,
        body: Dict[str, Any],
        jsep: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Send a message to a plugin handle."""
        data = {
            "janus": "message",
            "body": body,
        }
        if jsep:
            data["jsep"] = jsep

        result = await self._request(f"/{session_id}/{handle_id}", data)
        return result

    async def create_room(self, room_id: str) -> RoomInfo:
        """Create a new room on the Janus server."""
        # Create Janus session for this room
        session_id = await self._create_janus_session()
        try:
            handle_id = await self._attach_plugin(session_id)

            self._janus_sessions[room_id] = session_id
            self._janus_handles[room_id] = {"admin": handle_id}

            # Create VideoRoom. Janus stores native recordings using this prefix;
            # keep it under the same configured root returned by start_recording().
            room_num = stable_numeric_id(room_id, "room")  # Stable Janus numeric ID
            recording_root = (
                config.get("artifacts", {})
                .get("voice", {})
                .get("recording", {})
                .get("output_dir", "/tmp/janus-recordings")
            )
            safe_recording_root = resolve_recording_dir(str(recording_root))
            recording_prefix = safe_recording_root / safe_filename_component(room_id)

            await self._send_message(
                session_id,
                handle_id,
                {
                    "request": "create",
                    "room": room_num,
                    "description": room_id,
                    "publishers": 100,
                    "bitrate": 128000,
                    "fir_freq": 10,
                    "audiocodec": "opus",
                    "videocodec": "vp8,h264",
                    "record": True,
                    "filename": str(recording_prefix),
                    "acoustic_defense": self._acoustic_defense_to_dict(),
                },
            )
            # Do not retain a native root until Janus confirms room creation.
            self._janus_recording_roots[room_id] = str(safe_recording_root)

            logger.debug(f"Created Janus room: {room_id} (numeric: {room_num})")
        except Exception:
            self._janus_sessions.pop(room_id, None)
            self._janus_handles.pop(room_id, None)
            self._janus_recording_roots.pop(room_id, None)
            try:
                await self._request(f"/{session_id}", {"janus": "destroy"})
            except Exception as cleanup_exc:
                logger.debug(
                    "Failed to clean up Janus session %s after room creation "
                    "failure: %s",
                    session_id,
                    cleanup_exc,
                )
            raise

        return RoomInfo(id=room_id, peers=[], producers=[])

    async def close_room(self, room_id: str) -> bool:
        """Close a room on the Janus server."""
        if room_id in self._janus_recordings:
            await self.stop_recording(room_id)
        session_id = self._janus_sessions.get(room_id)
        if not session_id:
            self._janus_sessions.pop(room_id, None)
            self._janus_handles.pop(room_id, None)
            self._janus_recording_roots.pop(room_id, None)
            return False

        handle_id = self._janus_handles.get(room_id, {}).get("admin")
        if handle_id:
            room_num = stable_numeric_id(room_id, "room")
            await self._send_message(
                session_id,
                handle_id,
                {
                    "request": "destroy",
                    "room": room_num,
                },
            )

        # Destroy session
        await self._request(f"/{session_id}", {"janus": "destroy"})

        # L1 (Agent 34): drop producer-kind bookkeeping owned by this room's
        # peers so closing a room leaves no stale entries behind.
        for peer_key in list(self._janus_handles.get(room_id, {})):
            stale_kinds = [
                pid
                for pid in self._producer_kinds
                if isinstance(peer_key, str) and pid.startswith(f"{peer_key}_")
            ]
            for pid in stale_kinds:
                self._producer_kinds.pop(pid, None)
                self._producer_peers.pop(pid, None)

        del self._janus_sessions[room_id]
        if room_id in self._janus_handles:
            del self._janus_handles[room_id]
        self._janus_recording_roots.pop(room_id, None)

        logger.debug(f"Closed Janus room: {room_id}")
        return True

    async def join_room(self, room_id: str, peer_id: str) -> Dict[str, Any]:
        """Join a peer to a room."""
        session_id = self._janus_sessions.get(room_id)
        if not session_id:
            raise SFUConnectionError(
                f"Room {room_id} not found", backend="janus", url=self._api_url
            )

        # Create handle for this peer
        handle_id = await self._attach_plugin(session_id)

        if room_id not in self._janus_handles:
            self._janus_handles[room_id] = {}
        self._janus_handles[room_id][peer_id] = handle_id

        room_num = stable_numeric_id(room_id, "room")
        peer_num = stable_numeric_id(peer_id, "peer")

        # Join as publisher
        result = await self._send_message(
            session_id,
            handle_id,
            {
                "request": "join",
                "room": room_num,
                "ptype": "publisher",
                "id": peer_num,
                "display": peer_id,
                "acoustic_defense": self._acoustic_defense_to_dict(),
            },
        )

        plugindata = result.get("plugindata", {}).get("data", {})

        logger.debug(f"Peer {peer_id} joined Janus room {room_id}")

        return {
            "routerRtpCapabilities": {},  # Janus handles this differently
            "peers": [
                p.get("display", str(p.get("id")))
                for p in plugindata.get("publishers", [])
            ],
            "producers": [],
        }

    async def leave_room(self, room_id: str, peer_id: str) -> bool:
        """Remove a peer from a room."""
        session_id = self._janus_sessions.get(room_id)
        room_handles = self._janus_handles.get(room_id, {})
        handle_id = room_handles.get(peer_id)

        if session_id and handle_id:
            await self._send_message(session_id, handle_id, {"request": "leave"})

            # Detach handle
            await self._request(f"/{session_id}/{handle_id}", {"janus": "detach"})

            room_handles.pop(peer_id, None)

        # L1 (Agent 34): detach any subscriber handles this peer created via
        # consume() (consumer ids are prefixed "<peer_id>_sub_") so they do
        # not leak on the Janus side.
        if session_id:
            subscriber_ids = [
                cid
                for cid in room_handles
                if isinstance(cid, str) and cid.startswith(f"{peer_id}_sub_")
            ]
            for consumer_id in subscriber_ids:
                sub_handle = room_handles.pop(consumer_id, None)
                if sub_handle is None:
                    continue
                try:
                    await self._request(
                        f"/{session_id}/{sub_handle}", {"janus": "detach"}
                    )
                except Exception as e:
                    logger.debug(
                        f"Failed to detach Janus subscriber handle for "
                        f"{consumer_id}: {e}"
                    )

        # L1: drop producer-kind bookkeeping owned by this peer so it does
        # not grow unbounded across join/leave cycles.
        stale_kinds = [
            pid for pid in self._producer_kinds if pid.startswith(f"{peer_id}_")
        ]
        for pid in stale_kinds:
            self._producer_kinds.pop(pid, None)
            self._producer_peers.pop(pid, None)

        logger.debug(f"Peer {peer_id} left Janus room {room_id}")
        return True

    async def apply_remote_offer(
        self,
        room_id: str,
        peer_id: str,
        offer_sdp: str,
    ) -> Dict[str, Any]:
        """Negotiate the client's offer with the Janus VideoRoom plugin.

        Janus terminates the media session itself. The client's offer must be
        handed to the peer's publisher handle as a ``publish`` request carrying
        the ``jsep``, and Janus's own answer returned verbatim. There are no
        out-of-band transport parameters to hand the client, so an adapter that
        does not drive this handshake produces nothing usable -- and a manager
        that invents ICE credentials on its behalf produces a dead call. Raise
        when Janus does not answer so the offer fails closed.
        """
        session_id = self._janus_sessions.get(room_id)
        handle_id = self._janus_handles.get(room_id, {}).get(peer_id)
        if not session_id or not handle_id:
            raise SFUConnectionError(
                f"Peer {peer_id} not in Janus room {room_id}",
                backend="janus",
                url=self._api_url,
            )

        result = await self._send_message(
            session_id,
            handle_id,
            {"request": "publish", "audio": True, "video": True},
            jsep={"type": "offer", "sdp": offer_sdp},
        )

        jsep = result.get("jsep") or {}
        answer_sdp = jsep.get("sdp")
        if not answer_sdp:
            raise SFUConnectionError(
                "Janus did not return an SDP answer for the publish handshake",
                backend="janus",
                url=self._api_url,
            )

        logger.debug(f"Negotiated Janus media session for peer {peer_id}")
        return {"sdp": answer_sdp, "type": jsep.get("type", "answer")}

    async def add_ice_candidate(
        self,
        room_id: str,
        peer_id: str,
        candidate: str,
        sdp_mid: Optional[str] = None,
        sdp_mline_index: Optional[int] = None,
    ) -> bool:
        """Forward a trickled client candidate to the peer's Janus handle.

        The client talks to THIS gateway, not to Janus directly, so a trickled
        candidate never reaches the media plane on its own; without a
        ``trickle`` message Janus only learns what its own peer-reflexive
        discovery happens to find.
        """
        session_id = self._janus_sessions.get(room_id)
        handle_id = self._janus_handles.get(room_id, {}).get(peer_id)
        if not session_id or not handle_id:
            return False

        payload: Dict[str, Any] = {"candidate": candidate}
        if sdp_mid is not None:
            payload["sdpMid"] = sdp_mid
        if sdp_mline_index is not None:
            payload["sdpMLineIndex"] = sdp_mline_index

        try:
            await self._request(
                f"/{session_id}/{handle_id}",
                {"janus": "trickle", "candidate": payload},
            )
        except Exception as exc:
            logger.debug(f"Failed to forward ICE candidate to Janus: {exc}")
            return False
        return True

    async def create_transport(
        self,
        room_id: str,
        peer_id: str,
        direction: TransportDirection,
    ) -> SFUTransport:
        """Not applicable: Janus negotiates media in-band.

        The VideoRoom plugin terminates the WebRTC session; the client's offer
        goes to :meth:`apply_remote_offer` and Janus's own answer is returned.
        There are no transport parameters to hand the client, and returning an
        empty ``SFUTransport`` would only invite the manager to fabricate ICE
        credentials. Fail closed with a diagnosable error instead.
        """
        raise SFUConnectionError(
            "Janus negotiates media in-band via the VideoRoom publish "
            "handshake; create_transport is not applicable",
            backend="janus",
            url=self._api_url,
        )

    async def connect_transport(
        self,
        room_id: str,
        peer_id: str,
        transport_id: str,
        dtls_parameters: Dict[str, Any],
    ) -> bool:
        """Connect a transport with DTLS parameters."""
        # Janus handles this during configure
        return True

    async def produce(
        self,
        room_id: str,
        peer_id: str,
        transport_id: str,
        kind: MediaKind,
        rtp_parameters: Dict[str, Any],
    ) -> SFUProducer:
        """Create a producer to send media."""
        session_id = self._janus_sessions.get(room_id)
        handle_id = self._janus_handles.get(room_id, {}).get(peer_id)

        if not session_id or not handle_id:
            raise SFUConnectionError(
                f"Peer {peer_id} not in room {room_id}",
                backend="janus",
                url=self._api_url,
            )

        # Configure publishing
        await self._send_message(
            session_id,
            handle_id,
            {
                "request": "configure",
                "audio": kind == MediaKind.AUDIO,
                "video": kind == MediaKind.VIDEO,
            },
        )

        producer_id = f"{peer_id}_{kind.value}_{int(time.time() * 1000)}"

        self._producer_kinds[producer_id] = kind
        # H5: record the exact producing peer id at publish time so subscriber
        # feed resolution never has to guess from the id string. Producer ids
        # embed "standard" peer ids (``user_<id>_<kind>_<ts>``) whose first
        # underscore-delimited segment is just "user", so the old
        # ``split("_")[0]`` approach mapped every peer to the same bogus feed.
        self._producer_peers[producer_id] = peer_id

        return SFUProducer(
            id=producer_id,
            kind=kind,
            rtp_parameters=rtp_parameters,
            paused=False,
        )

    async def consume(
        self,
        room_id: str,
        peer_id: str,
        transport_id: str,
        producer_id: str,
        rtp_capabilities: Dict[str, Any],
    ) -> SFUConsumer:
        """Create a consumer to receive media."""
        session_id = self._janus_sessions.get(room_id)

        if not session_id:
            raise SFUConnectionError(
                f"Room {room_id} not found", backend="janus", url=self._api_url
            )

        # Create subscriber handle
        handle_id = await self._attach_plugin(session_id)

        room_num = stable_numeric_id(room_id, "room")

        # Resolve the producing peer's identity for the subscriber feed.
        # Prefer the exact peer id recorded at publish time; fall back to
        # stripping the ``_<kind>_<ts>`` suffix for producers created before
        # the mapping existed (peer ids may themselves contain underscores,
        # e.g. ``user_5``, so the last two fields are dropped, not the first).
        feed_peer = self._producer_peers.get(producer_id)
        if not feed_peer:
            parts = producer_id.split("_")
            feed_peer = "_".join(parts[:-2]) if len(parts) >= 3 else producer_id
        feed_num = stable_numeric_id(feed_peer, "peer")

        # Join as subscriber
        await self._send_message(
            session_id,
            handle_id,
            {
                "request": "join",
                "room": room_num,
                "ptype": "subscriber",
                "feed": feed_num,
            },
        )

        consumer_id = f"{peer_id}_sub_{producer_id}_{int(time.time() * 1000)}"

        # L1 (Agent 34): subscriber handles were attached to Janus but never
        # tracked, leaking the remote handle forever. Track them so they are
        # detached when the consuming peer leaves the room.
        if room_id not in self._janus_handles:
            self._janus_handles[room_id] = {}
        self._janus_handles[room_id][consumer_id] = handle_id

        kind = self._producer_kinds.get(producer_id, MediaKind.AUDIO)

        return SFUConsumer(
            id=consumer_id,
            producer_id=producer_id,
            kind=kind,
            rtp_parameters={},
            paused=False,
        )

    async def pause_producer(
        self,
        room_id: str,
        peer_id: str,
        producer_id: str,
    ) -> bool:
        """Pause a producer."""
        session_id = self._janus_sessions.get(room_id)
        handle_id = self._janus_handles.get(room_id, {}).get(peer_id)

        if session_id and handle_id:
            kind = self._producer_kinds.get(producer_id, MediaKind.AUDIO).value
            await self._send_message(
                session_id,
                handle_id,
                {
                    "request": "configure",
                    kind: False,
                },
            )
        return True

    async def resume_producer(
        self,
        room_id: str,
        peer_id: str,
        producer_id: str,
    ) -> bool:
        """Resume a producer."""
        session_id = self._janus_sessions.get(room_id)
        handle_id = self._janus_handles.get(room_id, {}).get(peer_id)

        if session_id and handle_id:
            kind = self._producer_kinds.get(producer_id, MediaKind.AUDIO).value
            await self._send_message(
                session_id,
                handle_id,
                {
                    "request": "configure",
                    kind: True,
                },
            )
        return True

    async def close_producer(
        self,
        room_id: str,
        peer_id: str,
        producer_id: str,
    ) -> bool:
        """Close a producer."""
        session_id = self._janus_sessions.get(room_id)
        handle_id = self._janus_handles.get(room_id, {}).get(peer_id)

        if session_id and handle_id:
            await self._send_message(session_id, handle_id, {"request": "unpublish"})

        # L1 (Agent 34): closed producers must drop their kind bookkeeping or
        # the map grows unbounded.
        self._producer_kinds.pop(producer_id, None)
        self._producer_peers.pop(producer_id, None)
        return True

    async def get_room_info(self, room_id: str) -> Optional[RoomInfo]:
        """Get information about a room."""
        session_id = self._janus_sessions.get(room_id)
        handle_id = self._janus_handles.get(room_id, {}).get("admin")

        if not session_id or not handle_id:
            return None

        room_num = stable_numeric_id(room_id, "room")

        result = await self._send_message(
            session_id,
            handle_id,
            {
                "request": "listparticipants",
                "room": room_num,
            },
        )

        plugindata = result.get("plugindata", {}).get("data", {})
        participants = plugindata.get("participants", [])

        return RoomInfo(
            id=room_id,
            peers=[p.get("display", str(p.get("id"))) for p in participants],
            producers=[],
        )

    async def get_router_capabilities(self, room_id: str) -> Dict[str, Any]:
        """Get RTP capabilities for a room's router."""
        # Janus doesn't expose router capabilities the same way
        return {
            "codecs": [
                {"mimeType": "audio/opus", "clockRate": 48000, "channels": 2},
                {"mimeType": "video/VP8", "clockRate": 90000},
                {"mimeType": "video/H264", "clockRate": 90000},
            ]
        }

    async def set_preferred_layers(
        self,
        room_id: str,
        peer_id: str,
        consumer_id: str,
        spatial_layer: int,
        temporal_layer: int,
    ) -> bool:
        """Apply a preferred simulcast layer to the peer's subscriber feeds.

        Janus VideoRoom has no mediasoup-style ``setConsumerPreferredLayers``;
        the equivalent is a ``configure`` on the *subscriber* handle carrying
        ``substream`` / ``temporal``. The BandwidthEstimator has no per-consumer
        mapping and calls this with an empty consumer id, so when none is given
        every subscriber handle owned by the peer is configured. Returns False
        when there is nothing to configure rather than reporting success.
        """
        session_id = self._janus_sessions.get(room_id)
        if not session_id:
            return False

        room_handles = self._janus_handles.get(room_id, {})
        if consumer_id:
            handles = [room_handles.get(consumer_id)]
        else:
            prefix = f"{peer_id}_sub_"
            handles = [
                handle
                for key, handle in room_handles.items()
                if isinstance(key, str) and key.startswith(prefix)
            ]
        handles = [handle for handle in handles if handle]
        if not handles:
            return False

        for handle_id in handles:
            await self._send_message(
                session_id,
                handle_id,
                {
                    "request": "configure",
                    "substream": spatial_layer,
                    "temporal": temporal_layer,
                },
            )
        return True

    def set_quality_mixin(self, quality_mixin: Any) -> None:
        """Wire the quality sink and start polling Janus for peer metrics.

        Janus is request/response only (no server-pushed scores on this
        transport), so quality is pulled from the room's participant list.
        """
        if getattr(self, "_closed", False):
            # close() stopped and dropped the reporter; rewiring here
            # would resurrect its polling loop on a closed adapter.
            raise RuntimeError("Janus adapter is closed")
        super().set_quality_mixin(quality_mixin)
        if self._quality_reporter is None:
            self._quality_reporter = QualityReporter(self)
        self._quality_reporter.start()

    async def collect_quality(self) -> List[tuple]:
        """Poll room participants for any per-peer metrics Janus reports.

        The VideoRoom ``listparticipants`` response carries ``id`` / ``display``
        and codec info; stat-aware deployments or plugins may additionally
        return ``bitrate`` / ``packet_loss`` / ``jitter`` / ``round_trip_time``
        / ``score``. Only participants carrying at least one numeric metric are
        reported, so stock Janus yields nothing rather than fabricated values.
        """
        samples: List[tuple] = []
        for room_id, session_id in list(self._janus_sessions.items()):
            handle_id = self._janus_handles.get(room_id, {}).get("admin")
            if not session_id or not handle_id:
                continue
            try:
                result = await self._send_message(
                    session_id,
                    handle_id,
                    {
                        "request": "listparticipants",
                        "room": stable_numeric_id(room_id, "room"),
                    },
                )
            except Exception as exc:
                logger.debug("Janus quality poll failed for room %s: %s", room_id, exc)
                continue
            participants = (
                result.get("plugindata", {}).get("data", {}).get("participants", [])
            )
            if not isinstance(participants, list):
                continue
            for participant in participants:
                if not isinstance(participant, dict):
                    continue
                peer_id = participant.get("display") or participant.get("id")
                metrics = parse_quality_metrics(participant)
                if peer_id is not None and metrics:
                    samples.append((room_id, str(peer_id), metrics))
        return samples

    async def start_recording(self, room_id: str, output_dir: str) -> Dict[str, Any]:
        """Start recording in a Janus room.

        Janus VideoRoom records natively when the room was created with
        ``record: true``. This method stores the recording metadata so
        :meth:`stop_recording` can return the final file paths.
        """
        if room_id not in self._janus_sessions:
            raise SFUConnectionError(
                f"Room {room_id} not found", backend="janus", url=self._api_url
            )

        safe_output_dir = resolve_recording_dir(output_dir)
        native_root = self._janus_recording_roots.get(room_id)
        if native_root is not None and str(safe_output_dir) != native_root:
            raise SFUConnectionError(
                "Janus recording output directory must match the room's "
                "configured native recording directory",
                backend="janus",
                url=self._api_url,
            )
        recording_id = (
            f"janus_rec_{safe_filename_component(room_id)}_{int(time.time())}"
        )
        self._janus_recordings[room_id] = {
            "recording_id": recording_id,
            "output_dir": str(safe_output_dir),
            "room_id": room_id,
        }

        logger.info(
            f"Started recording room {room_id} via Janus VideoRoom: "
            f"recording_id={recording_id}"
        )
        return {
            "recording_id": recording_id,
            "file_count": 1,
        }

    async def stop_recording(self, room_id: str) -> Optional[List[str]]:
        """Stop recording and return recorded file paths.

        Janus stores recordings in its configured output directory
        (typically ``/tmp/janus-recordings/``).  We return the known
        file paths based on the filename prefix set during room creation.
        """
        if room_id not in self._janus_recordings:
            logger.info(f"Room {room_id} is not recording")
            return None

        info = self._janus_recordings.pop(room_id)
        output_dir = str(resolve_recording_dir(info["output_dir"]))
        safe_room = safe_filename_component(room_id)

        filepaths: List[str] = []
        mjr_audio = os.path.join(output_dir, f"{safe_room}-audio.mjr")
        mjr_video = os.path.join(output_dir, f"{safe_room}-video.mjr")
        if os.path.exists(mjr_audio):
            filepaths.append(mjr_audio)
        if os.path.exists(mjr_video):
            filepaths.append(mjr_video)

        if not filepaths:
            filepaths.append(os.path.join(output_dir, f"{safe_room}.mjr"))

        logger.info(f"Stopped recording room {room_id}: {len(filepaths)} file(s)")
        return filepaths if filepaths else None

    async def health_check(self) -> bool:
        """Check if the Janus server is healthy."""
        try:
            result = await self._request("", {"janus": "info"})
            return result.get("janus") == "server_info"
        except Exception:
            return False

    async def close(self) -> None:
        """Stop active recordings, then close Janus sessions and HTTP state."""
        # Stop recordings before destroying their Janus sessions so native
        # recording metadata is drained rather than orphaned on shutdown.
        for room_id in list(self._janus_recordings):
            try:
                await self.stop_recording(room_id)
            except Exception as exc:
                logger.debug("Failed to stop Janus recording for %s: %s", room_id, exc)

        # Destroy all sessions
        for room_id, session_id in list(self._janus_sessions.items()):
            try:
                await self._request(f"/{session_id}", {"janus": "destroy"})
            except Exception as e:
                logger.debug(
                    f"Failed to destroy Janus session {session_id} for room {room_id}: {e}"
                )

        if self._quality_reporter is not None:
            self._quality_reporter.stop()
            self._quality_reporter = None

        self._janus_sessions.clear()
        self._janus_handles.clear()
        self._producer_kinds.clear()
        self._producer_peers.clear()
        self._janus_recordings.clear()
        self._janus_recording_roots.clear()

        # Latch closed only now: the session-destroy teardown above still
        # needs ``_get_session()``. From here on no new HTTP client may
        # be made.
        self._closed = True
        if self._session:
            await self._session.aclose()
            self._session = None
