"""Base class for SignalingManager with core initialization and attributes."""

import secrets
import time
from typing import Any, Dict, Optional

import utils.logger as logger

from ..models import VoiceConnection
from ..sfu import create_adapter, SFUAdapter


class SignalingManagerBase:
    """Base class containing core initialization and shared state."""

    _voice: Optional[Any]
    _events: Optional[Any]
    _sfu_backend: str
    _mediasoup_origin: str
    _sfu_config: Dict[str, Any]
    _sfu: Optional[SFUAdapter]
    _closed: bool
    _ice_builder: Any
    _ice_manager: Any
    _sdp_manipulator: Any
    _connections: Dict[int, VoiceConnection]
    _rooms: Dict[int, str]

    def __init__(
        self,
        voice_module: Optional[Any] = None,
        events_module: Optional[Any] = None,
        sfu_backend: str = "aiortc",
        mediasoup_url: str = "wss://localhost:4443",
        mediasoup_origin: str = "https://localhost",
        janus_url: str = "http://localhost:8088/janus",
        stun_urls: Optional[list[str]] = None,
        turn_urls: Optional[list[str]] = None,
        turn_secret: str = "",
        turn_ttl: int = 86400,
        turn_username: str = "",
        turn_credential: str = "",
        acoustic_defense_config: Optional[Dict[str, Any]] = None,
    ):
        """
        Initialize the signaling manager.

        Args:
            voice_module: Voice module for state management
            events_module: Events module for dispatching events
            sfu_backend: SFU backend to use (aiortc, mediasoup-ws, mediasoup, janus)
            mediasoup_url: Mediasoup server URL (WebSocket or REST)
            mediasoup_origin: Origin header for mediasoup-ws CORS
            janus_url: Janus API URL
            stun_urls: List of STUN server URLs
            turn_urls: List of TURN server URLs
            turn_secret: Shared secret for time-limited TURN credentials (coturn)
            turn_ttl: TURN credential TTL in seconds
            turn_username: Static TURN username (for services like metered.ca)
            turn_credential: Static TURN credential/password
            acoustic_defense_config: Optional acoustic eavesdropping defense configuration
        """
        from ..ice import ICECandidateManager
        from ..sdp import SDPManipulator
        from ..turn import ICEServerBuilder

        self._voice = voice_module
        self._events = events_module
        self._sfu_backend = sfu_backend
        self._mediasoup_origin = mediasoup_origin
        self._acoustic_defense_config = acoustic_defense_config or {}

        if sfu_backend == "aiortc":
            ice_servers = []
            if stun_urls:
                ice_servers.extend([{"urls": url} for url in stun_urls])
            if turn_urls:
                if turn_username and turn_credential:
                    ice_servers.extend(
                        [
                            {
                                "urls": url,
                                "username": turn_username,
                                "credential": turn_credential,
                            }
                            for url in turn_urls
                        ]
                    )
                elif turn_secret:
                    ice_servers.extend([{"urls": url} for url in turn_urls])

            self._sfu_config = {
                "backend": "aiortc",
                "ice_servers": ice_servers,
            }
        elif sfu_backend == "mediasoup-ws":
            ws_url = mediasoup_url
            if ws_url.startswith("https://"):
                ws_url = "wss://" + ws_url[8:]
            elif ws_url.startswith("http://"):
                ws_url = "ws://" + ws_url[7:]

            self._sfu_config = {
                "backend": "mediasoup-ws",
                "ws_url": ws_url,
                "origin": mediasoup_origin,
            }
        elif sfu_backend == "mediasoup":
            self._sfu_config = {
                "backend": "mediasoup",
                "api_url": mediasoup_url,
            }
        else:
            self._sfu_config = {
                "backend": sfu_backend,
                "api_url": janus_url,
            }

        self._sfu = None
        self._closed = False
        self._ice_builder = ICEServerBuilder(
            stun_urls=stun_urls,
            turn_urls=turn_urls,
            turn_secret=turn_secret,
            turn_ttl=turn_ttl,
            turn_username=turn_username,
            turn_credential=turn_credential,
        )
        self._ice_manager = ICECandidateManager()
        self._sdp_manipulator = SDPManipulator()
        self._connections = {}
        self._rooms = {}
        # Registry of minted media-plane tokens: token -> issuance metadata.
        # SECURITY: tokens issued via VoiceServerInfo MUST be persisted here
        # so media-plane operations can verify them (previously tokens were
        # minted and never checked anywhere).
        self._media_tokens: Dict[str, Dict[str, Any]] = {}

        logger.info(f"Signaling manager initialized with {sfu_backend} backend")

    def _get_timestamp(self) -> int:
        """Get current timestamp in milliseconds."""
        return int(time.time() * 1000)

    def _generate_session_id(self) -> str:
        """Generate a unique session ID."""
        return secrets.token_hex(16)

    def _voice_manager(self) -> Optional[Any]:
        """Return the voice manager backing ``_voice``, or ``None``.

        ``voice_module`` is the ``src.core.voice`` MODULE in production (see
        ``server/initializer.py``) and a manager instance in some tests. The
        permission guards need the private ``_get_server_channel`` /
        ``_require_permission`` helpers, which exist only on the manager: a
        plain ``getattr`` on the module returned ``None``, so the guards
        returned early and silently skipped their check. Resolve the module
        facade through its manager accessor so the check runs either way.
        """
        voice = self._voice
        if voice is None:
            return None
        if hasattr(voice, "_get_server_channel") and hasattr(
            voice, "_require_permission"
        ):
            return voice
        get_manager = getattr(voice, "_get_manager", None)
        if callable(get_manager):
            try:
                return get_manager()
            except Exception:
                return None
        return None

    def _get_room_id(self, channel_id: int) -> str:
        """Get or create room ID for a channel."""
        if channel_id not in self._rooms:
            self._rooms[channel_id] = f"voice_{channel_id}"
        return self._rooms[channel_id]

    def _get_sfu(self) -> SFUAdapter:
        """Get or create SFU adapter."""
        if getattr(self, "_closed", False):
            # close() dropped the adapter (``_sfu is None`` below); without
            # this latch the lazy-create branch would resurrect a fresh
            # SFU client -- HTTP/websocket sessions included -- on a
            # manager operators believe is shut down. Re-opening goes
            # through ``signaling.setup()``, which builds a new manager.
            raise RuntimeError("Signaling manager is closed")
        if self._sfu is None:
            sfu_kwargs = dict(self._sfu_config)
            if self._acoustic_defense_config:
                from ..sfu.acoustic_defense import AcousticDefenseConfig

                sfu_kwargs["acoustic_defense"] = AcousticDefenseConfig(
                    **self._acoustic_defense_config
                )
            self._sfu = create_adapter(**sfu_kwargs)
            try:
                if hasattr(self._sfu, "set_quality_mixin"):
                    from .quality_mixin import QualityMixin

                    if isinstance(self, QualityMixin):
                        self._sfu.set_quality_mixin(self)
            except Exception as mixin_error:
                # Quality reporting degrades gracefully without the mixin.
                logger.debug(f"SFU quality mixin attach failed: {mixin_error}")
            try:
                if hasattr(self._sfu, "set_renegotiation_sink"):
                    sink = getattr(self, "on_renegotiation_needed", None)
                    if callable(sink):
                        self._sfu.set_renegotiation_sink(sink)
            except Exception as sink_error:
                logger.debug(f"SFU renegotiation sink attach failed: {sink_error}")
        return self._sfu

    async def close(self) -> None:
        """Release resources held by the signaling manager.

        Closes the SFU adapter (and any HTTP sessions it owns) and drops
        active connection references so garbage collection can reclaim them
        without triggering ResourceWarning.
        """
        # Latch closed first so a concurrent ``_get_sfu()`` cannot create
        # a new adapter while the old one is being torn down.
        self._closed = True
        if self._sfu is not None:
            try:
                await self._sfu.close()
            except Exception as close_error:
                logger.debug(f"SFU close failed: {close_error}")
            self._sfu = None
        self._connections.clear()
        self._rooms.clear()
        self._media_tokens.clear()
