"""
Mediasoup SFU adapter - Integration with mediasoup-based SFU servers.

Makes actual HTTP requests to the mediasoup API.
"""

import asyncio
import os
import time
from typing import Dict, List, Optional, Any

import httpx

import utils.logger as logger

from src.utils.security import DiscardingCookieJar

from ..exceptions import SFUConnectionError, SFUTimeoutError
from .paths import (
    path_segment,
    resolve_recording_dir,
    ensure_within_recording_dir,
    safe_filename_component,
)
from .base import (
    SFUAdapter,
    SFUTransport,
    SFUProducer,
    SFUConsumer,
    RoomInfo,
    TransportDirection,
    MediaKind,
    AcousticDefenseConfig,
)
from .quality import QualityReporter, parse_quality_metrics


class MediasoupAdapter(SFUAdapter):
    """
    Adapter for mediasoup-based SFU servers.

    Expects a mediasoup server with a REST API following the common
    mediasoup-demo patterns.
    """

    def __init__(
        self,
        api_url: str,
        timeout: int = 10,
        acoustic_defense: Optional[AcousticDefenseConfig] = None,
    ):
        """
        Initialize the mediasoup adapter.

        Args:
            api_url: Base URL of the mediasoup API
            timeout: Request timeout in seconds
            acoustic_defense: Optional acoustic eavesdropping defense configuration
        """
        self._api_url = api_url.rstrip("/")
        self._timeout = timeout
        self._session: Optional[httpx.AsyncClient] = None
        self._closed = False
        self._recordings: Dict[str, Dict] = {}
        # room_id -> peers currently joined, used to poll per-peer stats.
        self._joined_peers: Dict[str, set] = {}
        # (room_id, peer_id) -> consumers created for that peer. Needed to
        # resolve the empty consumer id BandwidthEstimator passes; without it
        # the layer hint was sent to a path segment that cannot exist.
        self._consumers: Dict[tuple, List[SFUConsumer]] = {}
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
        """Get or create the HTTP client used for the mediasoup REST API."""
        if getattr(self, "_closed", False):
            # close() dropped the client (``_session is None``); without
            # this latch the lazy-create branch would resurrect a fresh
            # HTTP session on an adapter operators believe is shut down.
            # Reopening builds a new adapter.
            raise RuntimeError("Mediasoup adapter is closed")
        if self._session is None:
            # Discarding cookie jar: this pooled client serves every room
            # for the adapter's lifetime, each request a one-shot mediasoup
            # REST call. That API is a machine API that never uses cookies,
            # so a Set-Cookie planted in one response must not persist and
            # replay on later requests below the header gates.
            self._session = httpx.AsyncClient(
                timeout=self._timeout, cookies=DiscardingCookieJar()
            )
        return self._session

    async def _request(
        self,
        method: str,
        endpoint: str,
        data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Make an HTTP request to the mediasoup API.

        Args:
            method: HTTP method
            endpoint: API endpoint
            data: Request body data

        Returns:
            Response JSON
        """
        session = await self._get_session()
        url = f"{self._api_url}{endpoint}"

        try:
            response = await session.request(
                method,
                url,
                json=data,
                headers={"Content-Type": "application/json"},
            )
            if response.status_code >= 400:
                text = response.text
                raise SFUConnectionError(
                    f"Mediasoup API error: {response.status_code} - {text}",
                    backend="mediasoup",
                    url=url,
                )

            # Match the media type only, so a server sending
            # ``application/json; charset=utf-8`` still takes the JSON path.
            content_type = response.headers.get("content-type", "")
            if content_type.split(";")[0].strip() == "application/json":
                return response.json()
            return {}

        except (asyncio.TimeoutError, httpx.TimeoutException):
            raise SFUTimeoutError(
                "Mediasoup request timed out",
                operation=endpoint,
                timeout_ms=self._timeout * 1000,
            )
        except Exception as e:
            if isinstance(e, (SFUConnectionError, SFUTimeoutError)):
                raise
            raise SFUConnectionError(
                f"Mediasoup connection failed: {e}", backend="mediasoup", url=url
            )

    async def create_room(self, room_id: str) -> RoomInfo:
        """Create a new room on the mediasoup server."""
        result = await self._request(
            "POST",
            "/rooms",
            {
                "roomId": room_id,
                "acoustic_defense": self._acoustic_defense_to_dict(),
            },
        )

        logger.debug(f"Created mediasoup room: {room_id}")

        return RoomInfo(
            id=room_id,
            peers=result.get("peers", []),
            producers=result.get("producers", []),
        )

    async def close_room(self, room_id: str) -> bool:
        """Close a room on the mediasoup server."""
        if room_id in self._recordings:
            await self.stop_recording(room_id)
        await self._request("DELETE", f"/rooms/{path_segment(room_id, 'room_id')}")
        self._joined_peers.pop(room_id, None)
        self._forget_consumers(room_id)
        logger.debug(f"Closed mediasoup room: {room_id}")
        return True

    async def join_room(self, room_id: str, peer_id: str) -> Dict[str, Any]:
        """Join a peer to a room."""
        result = await self._request(
            "POST",
            f"/rooms/{path_segment(room_id, 'room_id')}/peers",
            {
                "peerId": peer_id,
                "acoustic_defense": self._acoustic_defense_to_dict(),
            },
        )

        self._joined_peers.setdefault(room_id, set()).add(peer_id)
        logger.debug(f"Peer {peer_id} joined room {room_id}")

        return {
            "routerRtpCapabilities": result.get("routerRtpCapabilities", {}),
            "peers": result.get("peers", []),
            "producers": result.get("producers", []),
        }

    async def leave_room(self, room_id: str, peer_id: str) -> bool:
        """Remove a peer from a room."""
        await self._request(
            "DELETE",
            f"/rooms/{path_segment(room_id, 'room_id')}/peers/{path_segment(peer_id, 'peer_id')}",
        )
        peers = self._joined_peers.get(room_id)
        if peers is not None:
            peers.discard(peer_id)
            if not peers:
                self._joined_peers.pop(room_id, None)
        self._forget_consumers(room_id, peer_id)
        logger.debug(f"Peer {peer_id} left room {room_id}")
        return True

    def _forget_consumers(self, room_id: str, peer_id: Optional[str] = None) -> None:
        """Drop tracked consumers when a peer or the whole room is torn down."""
        if peer_id is not None:
            self._consumers.pop((room_id, peer_id), None)
            return
        for key in [key for key in self._consumers if key[0] == room_id]:
            self._consumers.pop(key, None)

    async def create_transport(
        self,
        room_id: str,
        peer_id: str,
        direction: TransportDirection,
    ) -> SFUTransport:
        """Create a WebRTC transport for a peer."""
        result = await self._request(
            "POST",
            f"/rooms/{path_segment(room_id, 'room_id')}/peers/{path_segment(peer_id, 'peer_id')}/transports",
            {
                "direction": direction.value,
                "sctpCapabilities": None,
            },
        )

        transport = SFUTransport(
            id=result["id"],
            direction=direction,
            ice_parameters=result.get("iceParameters", {}),
            ice_candidates=result.get("iceCandidates", []),
            dtls_parameters=result.get("dtlsParameters", {}),
            sctp_parameters=result.get("sctpParameters"),
        )

        logger.debug(f"Created transport {transport.id} for peer {peer_id}")

        return transport

    async def connect_transport(
        self,
        room_id: str,
        peer_id: str,
        transport_id: str,
        dtls_parameters: Dict[str, Any],
    ) -> bool:
        """Connect a transport with DTLS parameters."""
        await self._request(
            "POST",
            f"/rooms/{path_segment(room_id, 'room_id')}/peers/{path_segment(peer_id, 'peer_id')}/transports/{path_segment(transport_id, 'transport_id')}/connect",
            {"dtlsParameters": dtls_parameters},
        )

        logger.debug(f"Connected transport {transport_id}")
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
        result = await self._request(
            "POST",
            f"/rooms/{path_segment(room_id, 'room_id')}/peers/{path_segment(peer_id, 'peer_id')}/transports/{path_segment(transport_id, 'transport_id')}/produce",
            {
                "kind": kind.value,
                "rtpParameters": rtp_parameters,
            },
        )

        producer = SFUProducer(
            id=result["id"],
            kind=kind,
            rtp_parameters=rtp_parameters,
            paused=result.get("paused", False),
        )

        logger.debug(f"Created producer {producer.id} ({kind.value})")

        return producer

    async def consume(
        self,
        room_id: str,
        peer_id: str,
        transport_id: str,
        producer_id: str,
        rtp_capabilities: Dict[str, Any],
    ) -> SFUConsumer:
        """Create a consumer to receive media."""
        result = await self._request(
            "POST",
            f"/rooms/{path_segment(room_id, 'room_id')}/peers/{path_segment(peer_id, 'peer_id')}/transports/{path_segment(transport_id, 'transport_id')}/consume",
            {
                "producerId": producer_id,
                "rtpCapabilities": rtp_capabilities,
            },
        )

        consumer = SFUConsumer(
            id=result["id"],
            producer_id=producer_id,
            kind=MediaKind(result["kind"]),
            rtp_parameters=result.get("rtpParameters", {}),
            paused=result.get("paused", False),
        )

        self._consumers.setdefault((room_id, peer_id), []).append(consumer)

        logger.debug(f"Created consumer {consumer.id} for producer {producer_id}")

        return consumer

    async def pause_producer(
        self,
        room_id: str,
        peer_id: str,
        producer_id: str,
    ) -> bool:
        """Pause a producer."""
        await self._request(
            "POST",
            f"/rooms/{path_segment(room_id, 'room_id')}/peers/{path_segment(peer_id, 'peer_id')}/producers/{path_segment(producer_id, 'producer_id')}/pause",
        )
        return True

    async def resume_producer(
        self,
        room_id: str,
        peer_id: str,
        producer_id: str,
    ) -> bool:
        """Resume a producer."""
        await self._request(
            "POST",
            f"/rooms/{path_segment(room_id, 'room_id')}/peers/{path_segment(peer_id, 'peer_id')}/producers/{path_segment(producer_id, 'producer_id')}/resume",
        )
        return True

    async def close_producer(
        self,
        room_id: str,
        peer_id: str,
        producer_id: str,
    ) -> bool:
        """Close a producer."""
        await self._request(
            "DELETE",
            f"/rooms/{path_segment(room_id, 'room_id')}/peers/{path_segment(peer_id, 'peer_id')}/producers/{path_segment(producer_id, 'producer_id')}",
        )
        return True

    async def get_room_info(self, room_id: str) -> Optional[RoomInfo]:
        """Get information about a room."""
        try:
            result = await self._request(
                "GET", f"/rooms/{path_segment(room_id, 'room_id')}"
            )
            return RoomInfo(
                id=room_id,
                peers=result.get("peers", []),
                producers=result.get("producers", []),
            )
        except SFUConnectionError:
            return None

    async def get_router_capabilities(self, room_id: str) -> Dict[str, Any]:
        """Get RTP capabilities for a room's router."""
        result = await self._request(
            "GET", f"/rooms/{path_segment(room_id, 'room_id')}/routerCapabilities"
        )
        return result.get("rtpCapabilities", result)

    async def set_preferred_layers(
        self,
        room_id: str,
        peer_id: str,
        consumer_id: str,
        spatial_layer: int,
        temporal_layer: int,
    ) -> bool:
        """Set preferred simulcast layers for the peer's consumers.

        An empty ``consumer_id`` (how ``BandwidthEstimator`` calls this) means
        "every consumer this peer receives". Previously the empty id went
        straight into ``path_segment``, which rejects it -- so the request
        raised ``ValueError`` and the degradation hint never reached the SFU
        on this backend. Video consumers are preferred because layers are only
        meaningful for simulcast video. Returns False when no layer request
        could be issued.
        """
        if consumer_id:
            consumer_ids = [consumer_id]
        else:
            consumers = self._consumers.get((room_id, peer_id), [])
            consumer_ids = [
                consumer.id
                for consumer in consumers
                if consumer.kind is MediaKind.VIDEO
            ] or [consumer.id for consumer in consumers]

        if not consumer_ids:
            logger.debug(
                f"No consumers to configure for peer {peer_id} in room {room_id}"
            )
            return False

        # An SFU rejection propagates rather than being swallowed: reporting
        # success on a failed layer change is the fail-open shape this audit
        # exists to remove (see test_mediasoup_simulcast_layer_manipulation).
        for target_id in consumer_ids:
            await self._request(
                "POST",
                f"/rooms/{path_segment(room_id, 'room_id')}/peers/{path_segment(peer_id, 'peer_id')}/consumers/{path_segment(target_id, 'consumer_id')}/preferredLayers",
                {
                    "spatialLayer": spatial_layer,
                    "temporalLayer": temporal_layer,
                },
            )

        return True

    def set_quality_mixin(self, quality_mixin: Any) -> None:
        """Wire the quality sink and start polling SFU stats for it.

        This adapter is request/response only -- the SFU never pushes scores
        -- so quality is pulled from per-peer stat records instead.
        """
        if getattr(self, "_closed", False):
            # close() stopped and dropped the reporter; rewiring here
            # would resurrect its polling loop on a closed adapter.
            raise RuntimeError("Mediasoup adapter is closed")
        super().set_quality_mixin(quality_mixin)
        if self._quality_reporter is None:
            self._quality_reporter = QualityReporter(self)
        self._quality_reporter.start()

    async def collect_quality(self) -> List[tuple]:
        """Poll per-peer transport stats into quality samples.

        The REST contract mirrors the rest of this adapter:
        ``GET /rooms/{room}/peers/{peer}/stats`` answered with a list of stat
        records (or a ``{"stats": [...]}`` envelope) using ``bitrate`` /
        ``packetLoss`` / ``jitter`` / ``roundTripTime`` / ``score`` field
        names. Peers that report nothing are skipped rather than guessed at.
        """
        samples: List[tuple] = []
        for room_id, peer_ids in list(self._joined_peers.items()):
            for peer_id in list(peer_ids):
                try:
                    payload = await self._request(
                        "GET",
                        f"/rooms/{path_segment(room_id, 'room_id')}"
                        f"/peers/{path_segment(peer_id, 'peer_id')}/stats",
                    )
                except Exception as exc:
                    logger.debug(
                        "Mediasoup quality poll failed for %s in %s: %s",
                        peer_id,
                        room_id,
                        exc,
                    )
                    continue
                records = (
                    payload.get("stats", payload)
                    if isinstance(payload, dict)
                    else payload
                )
                metrics = parse_quality_metrics(records)
                if metrics:
                    samples.append((room_id, peer_id, metrics))
        return samples

    async def start_recording(self, room_id: str, output_dir: str) -> Dict[str, Any]:
        """Start recording by creating a recorder transport on the room."""
        safe_output_dir = resolve_recording_dir(output_dir)
        recording_id = f"rec_{safe_filename_component(room_id)}_{int(time.time())}"
        try:
            result = await self._request(
                "POST",
                f"/rooms/{path_segment(room_id, 'room_id')}/recording/start",
                {
                    "outputDir": str(safe_output_dir),
                    "recordingId": recording_id,
                    "acoustic_defense": self._acoustic_defense_to_dict(),
                },
            )
        except SFUConnectionError:
            logger.warning(
                f"Mediasoup REST API does not support recording endpoints; "
                f"recording for room {room_id} will be tracked locally"
            )
            result = {}

        file_count = result.get("file_count", 0)
        self._recordings[room_id] = {
            "recording_id": recording_id,
            "output_dir": str(safe_output_dir),
            "file_count": file_count,
        }
        logger.info(
            f"Recording started for room {room_id} (id={recording_id}, files={file_count})"
        )
        return {"recording_id": recording_id, "file_count": file_count}

    async def stop_recording(self, room_id: str) -> Optional[List[str]]:
        """Stop recording and return file paths."""
        info = self._recordings.pop(room_id, None)
        if not info:
            logger.info(
                f"Stop recording called for room {room_id} but no active recording found"
            )
            return None

        try:
            result = await self._request(
                "POST",
                f"/rooms/{path_segment(room_id, 'room_id')}/recording/stop",
                {"recordingId": info["recording_id"]},
            )
            files: List[str] = result.get("files", [])
            if files:
                logger.info(f"Recording stopped for room {room_id}, files={len(files)}")
                return files
        except SFUConnectionError:
            logger.warning(
                f"Mediasoup REST API does not support recording stop; "
                f"recording for room {room_id} was tracked locally only"
            )

        fallback = ensure_within_recording_dir(
            os.path.join(info["output_dir"], f"{info['recording_id']}.webm"),
            info["output_dir"],
        )
        return [str(fallback)]

    async def health_check(self) -> bool:
        """Check if the mediasoup server is healthy."""
        try:
            await self._request("GET", "/health")
            return True
        except Exception:
            return False

    async def close(self) -> None:
        """Stop active recordings before closing the HTTP session."""
        for room_id in list(self._recordings):
            try:
                await self.stop_recording(room_id)
            except Exception as exc:
                logger.debug(
                    "Failed to stop mediasoup recording for %s: %s", room_id, exc
                )
        if self._quality_reporter is not None:
            self._quality_reporter.stop()
            self._quality_reporter = None
        self._recordings.clear()
        # Latch closed only now: the recording teardown above still needs
        # ``_get_session()``. From here on no new HTTP client may be made.
        self._closed = True
        if self._session:
            await self._session.aclose()
            self._session = None
