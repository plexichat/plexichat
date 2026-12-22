# pyright: reportAttributeAccessIssue=false
import os
import signal
import asyncio
import secrets
import threading
from typing import Optional, Dict, Any, Callable, TYPE_CHECKING

if TYPE_CHECKING:
    from src.core.database import Database

import utils.logger as logger
import utils.config as config
import utils.version as version

VERSION = "1.0.0a252"

#: Grace between announcing shutdown and closing gateway sockets. Readiness
#: already answers 503 when the signal arrives, so this is also the window a
#: load balancer gets to observe the drain before the sockets go away.
DRAIN_GRACE_SECONDS = 2.0

#: Daemon workers started by ``initialize_modules`` that write through the
#: shared DB/Valkey handles. ``cleanup`` stops and joins each one BEFORE it
#: closes those handles: a daemon still mid-cycle would otherwise write into a
#: closed database. Every entry must expose ``stop()`` that signals its loop
#: and joins the thread; the label is only used in logs. Append here when
#: another module worker grows a stop hook.
_BACKGROUND_WORKER_MODULES: tuple[tuple[str, str], ...] = (
    ("stash_cleanup", "Stash cleanup"),
    ("reaper", "Account reaper"),
    ("dsar_harvester", "DSAR harvester"),
    ("artifact_retention", "Artifact retention"),
    ("webhook_delivery", "Webhook delivery"),
    ("scheduled_dispatcher", "Scheduled message dispatcher"),
)


def _gateway_ws_max_size() -> int:
    """Transport-level WebSocket message ceiling handed to uvicorn.

    uvicorn assembles a complete WebSocket message before the ASGI app can
    inspect it, so the gateway's own frame guard only rejects an oversized
    message *after* the bytes were buffered -- and uvicorn queues up to
    ``ws_max_queue`` (32) messages per connection, multiplying that. Its
    default ceiling is 16 MiB; the gateway's is at most 256 KiB. Reuse the
    gateway's configured, hard-clamped limit so the transport closes the
    message first (1009) and only legitimate frames ever reach the app.
    """
    from src.api.websocket.frames import inbound_frame_limit

    return inbound_frame_limit()


def _build_uvicorn_server(uvi_config: Any, owner: "PlexichatServer") -> Any:
    """Create uvicorn's server with drain-aware signal handling.

    uvicorn installs its own SIGINT/SIGTERM handlers for the whole duration of
    ``serve()`` (``capture_signals``), replacing anything registered around
    ``Server.run()``. Drain logic registered there only ran after uvicorn
    re-raised the captured signal -- i.e. after the socket was already closed
    and clients disconnected. It has to live on the server's own
    ``handle_exit`` instead.
    """
    import uvicorn

    class _DrainAwareServer(uvicorn.Server):
        def handle_exit(self, sig, frame):
            # First signal: keep serving while the gateway drains, then let
            # the drain coroutine set ``should_exit``. A second signal (or no
            # running loop) falls back to uvicorn's immediate/forced shutdown.
            if not self.should_exit and owner.request_drain():
                return
            super().handle_exit(sig, frame)

    return _DrainAwareServer(uvi_config)


class PlexichatServer:
    """Main server class with lifecycle management."""

    def __init__(self):
        self.app = None
        self.server = None
        self.db: Optional["Database"] = None
        self.shutdown_event = threading.Event()
        self.restart_requested = False
        self._modules = {}
        self._shutdown_hooks: list[tuple[str, Callable[[], Any]]] = []
        self.worker_id = secrets.token_hex(4)

    def get_default_config(self) -> Dict[str, Any]:
        from src.config_defaults import get_default_config as fetch_default_config

        return fetch_default_config(version=VERSION)

    def validate_config(self) -> None:
        from src.config_schema import build_schema, is_production, validate

        defaults = self.get_default_config()
        current = config.get_all()

        allowed_extra: list[str] = []
        try:
            from src.server.config_loader import env_override_paths

            allowed_extra = env_override_paths()
        except Exception:
            allowed_extra = []

        result = validate(current, build_schema(defaults), allowed_extra=allowed_extra)

        if result.missing:
            logger.warning(f"Missing configuration keys: {', '.join(result.missing)}")

        if result.type_mismatches:
            error_msg = (
                f"Configuration type mismatches: {', '.join(result.type_mismatches)}"
            )
            logger.error(error_msg)
            raise ValueError(error_msg)

        if result.unknown:
            unknown_msg = "Unknown configuration keys (ignored): " + ", ".join(
                result.unknown
            )
            if is_production(current):
                # A typo like ``admin_ui.require_opt`` silently no-ops; in
                # production that is a security-relevant misconfiguration.
                logger.error(unknown_msg)
                raise ValueError(unknown_msg)
            logger.warning(unknown_msg)

    async def notify_clients_shutdown(self, message: str = "Server shutting down"):
        try:
            from src.api.routes.version import set_server_state
            from src.api.schemas.version import ServerState

            set_server_state(ServerState.SHUTTING_DOWN, message=message)
        except Exception as e:
            logger.debug(f"Could not update server shutdown state: {e}")

        try:
            from src.api import websocket

            if websocket.is_setup():
                await websocket.broadcast_server_status(
                    {"state": "shutting_down", "message": message, "restart_at": None}
                )
                logger.info("Notified clients of shutdown")
        except Exception as e:
            logger.debug(f"Could not notify clients: {e}")

    async def notify_clients_restart(self, estimated_seconds: int = 10):
        try:
            from src.api.routes.version import set_server_state
            from src.api.schemas.version import ServerState

            set_server_state(
                ServerState.RESTARTING,
                message="Server is restarting",
                estimated_downtime=estimated_seconds,
            )
        except Exception as e:
            logger.debug(f"Could not update server restart state: {e}")

        try:
            from src.api import websocket

            if websocket.is_setup():
                await websocket.broadcast_server_status(
                    {
                        "state": "restarting",
                        "message": "Server is restarting",
                        "estimated_downtime_seconds": estimated_seconds,
                    }
                )
                logger.info("Notified clients of restart")
        except Exception as e:
            logger.debug(f"Could not notify clients: {e}")

    def request_drain(self) -> bool:
        """Mark draining and schedule the graceful gateway shutdown.

        Called from the serving loop's signal handler (see
        :func:`_build_uvicorn_server`). Returns True when the drain was
        scheduled -- the caller must then NOT let uvicorn start tearing
        connections down yet. Returns False when a drain is already in
        progress (second signal) or no loop is available, so the caller falls
        back to uvicorn's shutdown semantics.
        """
        if self.shutdown_event.is_set():
            return False
        self.shutdown_event.set()
        try:
            from src.server.drain import mark_draining

            mark_draining()
        except Exception:
            pass
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop is None or not loop.is_running():
            return False
        asyncio.run_coroutine_threadsafe(self._drain_and_stop(), loop)
        return True

    async def _drain_and_stop(self, grace_seconds: float = DRAIN_GRACE_SECONDS) -> None:
        """Close gateway clients gracefully, then let uvicorn shut down.

        Runs on the serving loop after the first SIGINT/SIGTERM. Keeping
        ``should_exit`` unset until this finishes lets the gateway deliver its
        SERVER_STATUS notice and close sockets with SERVER_SHUTDOWN (4017),
        flushing pending frames, instead of uvicorn tearing them down with its
        generic 1012 close.
        """
        try:
            await self.notify_clients_shutdown()
        except Exception as e:
            logger.debug(f"Could not notify clients during drain: {e}")
        try:
            if grace_seconds > 0:
                await asyncio.sleep(grace_seconds)
            from src.api import websocket

            if websocket.is_setup():
                await websocket.close_all_connections(notify_first=False)
        except Exception as e:
            logger.debug(f"Could not close gateway connections during drain: {e}")
        finally:
            if self.server is not None:
                self.server.should_exit = True

    def register_shutdown_hook(self, name: str, hook: Callable[[], Any]) -> None:
        """Register a hook that ``cleanup`` runs before closing DB/Valkey.

        Hooks are synchronous and run in registration order. A background
        worker registers its ``stop`` so an in-flight cycle is signalled and
        joined while the handles it writes through are still open.
        """
        self._shutdown_hooks.append((name, hook))

    def _register_worker_shutdown_hooks(self) -> None:
        """Register the stop hooks of the module daemon workers."""
        registered = {name for name, _hook in self._shutdown_hooks}
        for key, label in _BACKGROUND_WORKER_MODULES:
            if label in registered:
                continue
            worker = self._modules.get(key)
            stop = getattr(worker, "stop", None)
            if callable(stop):
                self.register_shutdown_hook(label, stop)
        # The notification dispatcher is a process-wide singleton rather than
        # a module in ``_modules``; its shutdown is permanent (refuses new
        # work, drains, joins) unlike the reusable drain() used at exit.
        if "Notification dispatcher" not in registered:
            try:
                from src.core.notifications.background import (
                    shutdown_all_dispatchers,
                )

                self.register_shutdown_hook(
                    "Notification dispatcher", shutdown_all_dispatchers
                )
            except Exception as e:
                logger.debug(f"Could not register notification dispatcher hook: {e}")

    def _run_shutdown_hooks(self) -> None:
        """Run and clear the registered shutdown hooks.

        Idempotent: the list is swapped out first, so a hook that fails (or a
        second cleanup call) never runs an earlier hook twice. One failing
        hook must not keep the rest from stopping, nor prevent the handles
        from closing.
        """
        hooks, self._shutdown_hooks = self._shutdown_hooks, []
        for name, hook in hooks:
            try:
                logger.info(f"Stopping {name}...")
                hook()
            except Exception as e:
                logger.error(f"Shutdown hook for {name} failed: {e}")

    def cleanup(self) -> None:
        logger.info("Cleaning up resources...")

        if not self.shutdown_event.is_set():
            self.shutdown_event.set()

        try:
            from src.api.routes.version import get_server_state, set_server_state
            from src.api.schemas.version import ServerState

            if get_server_state() == ServerState.RUNNING:
                set_server_state(
                    ServerState.SHUTTING_DOWN, message="Server shutting down"
                )
        except Exception as e:
            logger.debug(f"Could not update cleanup shutdown state: {e}")

        try:
            from src.api import websocket

            if websocket.is_setup():
                manager = websocket.get_session_manager()
                manager.clear_all_global_sessions()
        except Exception as e:
            logger.debug(f"Error cleaning up global sessions: {e}")

        # Stop module daemon workers BEFORE the DB/Valkey handles below are
        # closed. Their stop hooks signal the loop and join the thread, so a
        # cycle already in flight finishes instead of racing the close with
        # writes into a closed database.
        self._register_worker_shutdown_hooks()
        self._run_shutdown_hooks()

        if self.db:
            try:
                self.db.close()
                logger.info("Database connection closed")
            except Exception as e:
                logger.error(f"Error closing database: {e}")

        # Release the Snowflake node-id lease BEFORE the Valkey handle closes.
        # The atexit fallback runs after cleanup, when the client is already
        # closed; release() fails closed there and the slot stays leased for
        # its full TTL, blocking a sibling worker from claiming it.
        try:
            from src.core.database.valkey_node_id import release_all

            released = release_all()
            if released:
                logger.info(f"Released {released} Snowflake node-id lease(s)")
        except Exception as e:
            logger.debug(f"Error releasing Snowflake node-id leases: {e}")

        # Close the blocking Valkey handle off the loop (the async handle was
        # already closed by the app lifespan while its loop was still alive).
        try:
            from src.core.database.valkey_client import get_client

            valkey_client = get_client()
            if valkey_client is not None:
                valkey_client.close()
                logger.info("Valkey connection closed")
        except Exception as e:
            logger.error(f"Error closing Valkey connection: {e}")

        logger.info("Cleanup complete")

    def run(self, host: Optional[str] = None, port: Optional[int] = None) -> bool:
        import uvicorn

        server_config = config.get("server", {})
        host = host or server_config.get("host", "127.0.0.1")
        port = port or server_config.get("port", 8000)

        ssl_config = {}
        tls_config = config.get("tls", {})
        use_https = False

        if tls_config.get("enabled", False) or tls_config.get(
            "auto_generate_self_signed", False
        ):
            from src.core import tls

            ssl_config = tls.get_tls_config()
            if ssl_config:
                use_https = True
                logger.info("TLS enabled - server will use HTTPS")

        if self.app is None:
            raise RuntimeError("Server app is not initialized; cannot start.")
        if host is None:
            raise RuntimeError("Server host is not configured; cannot start.")
        if port is None:
            raise RuntimeError("Server port is not configured; cannot start.")

        plexi_level = config.get("logging", {}).get("level", "info").lower()
        uvi_level = plexi_level if plexi_level not in ("debug", "trace") else "info"

        # Honour X-Forwarded-Proto / X-Forwarded-For from the reverse proxy.
        #
        # Without this, every request behind a TLS-terminating proxy looks like
        # plain http to the app: generated absolute URLs came out wrong -- the
        # /docs/ trailing-slash redirect pointed at http://, and the docs pages
        # advertised "REST http://..." and "Gateway ws://..." to copy from.
        #
        # Only a peer in api.trusted_proxies may set those headers, and it is
        # the same list get_client_ip already trusts, so a client cannot spoof
        # its own scheme or address through them.
        api_config = config.get("api", {})
        trusted_proxies = api_config.get("trusted_proxies") or []
        forwarded_allow_ips = ",".join(str(proxy) for proxy in trusted_proxies)

        uvi_config = uvicorn.Config(
            self.app,
            host=host,
            port=port,
            log_level=uvi_level,
            # uvicorn's built-in access log writes the full request URL,
            # query string included, straight to stdout (shipped to log
            # collectors). Signed media URLs (?sig=), password-reset links
            # (?token=) and OAuth callbacks (?code=) would leak their bearer
            # credential there. LoggingMiddleware already emits a sanitized
            # access log, so disable the redundant unsanitized sink.
            access_log=False,
            loop="asyncio",
            proxy_headers=True,
            forwarded_allow_ips=forwarded_allow_ips or "127.0.0.1",
            # Bound a single WebSocket message at the transport, before
            # uvicorn buffers it and long before the gateway's own guard can
            # run. See ``_gateway_ws_max_size``.
            ws_max_size=_gateway_ws_max_size(),
            **ssl_config,
        )

        self.server = _build_uvicorn_server(uvi_config, self)
        if self.server is None:
            raise RuntimeError("Failed to create uvicorn server instance.")

        def signal_handler(signum, frame):
            signal_map = {
                signal.SIGINT: "SIGINT",
            }
            if hasattr(signal, "SIGTERM"):
                signal_map[signal.SIGTERM] = "SIGTERM"

            signal_name = signal_map.get(signum, f"signal {signum}")

            if self.shutdown_event.is_set():
                logger.warning(
                    f"Received second {signal_name}, forcing immediate exit..."
                )
                os._exit(1)

            logger.info(f"Received {signal_name}, initiating graceful shutdown...")
            self.shutdown_event.set()

            # Flip the drain flag so /api/v1/ready returns 503 and the load
            # balancer deregisters this replica before the socket closes.
            try:
                from src.server.drain import mark_draining

                mark_draining()
            except Exception:
                pass

            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = None

            if loop and loop.is_running():
                asyncio.run_coroutine_threadsafe(self.notify_clients_shutdown(), loop)

            if self.server:
                self.server.should_exit = True

        signal.signal(signal.SIGINT, signal_handler)

        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, signal_handler)

        logger.info("All modules initialized successfully")
        logger.info("=" * 60)

        ver = version.current_string()
        protocol = "https" if use_https else "http"
        server_line = f"Server: {protocol}://{host}:{port}"
        api_line = f"API:    {protocol}://{host}:{port}/api/v1"
        docs_line = f"Docs:   {protocol}://{host}:{port}/docs"
        tls_line = "TLS:    Enabled (self-signed)" if use_https else "TLS:    Disabled"

        print(f"""
+==============================================================+
|                    Plexichat API Server                      |
|                      Version {ver:<32}|
+==============================================================+
|  {server_line:<60}|
|  {api_line:<60}|
|  {docs_line:<60}|
|  {tls_line:<60}|
+--------------------------------------------------------------+
|  Press Ctrl+C for graceful shutdown                          |
|  Data stored in: ~/.plexichat/                               |
+==============================================================+
        """)

        self.server.run()

        self.cleanup()

        return self.restart_requested
