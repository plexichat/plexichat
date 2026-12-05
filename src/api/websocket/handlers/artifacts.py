"""
Artifact handlers - Handle artifact real-time fabric opcodes.

Registers handlers for:

- ``ARTIFACT_SUBSCRIBE`` (60): register the connection's user as a subscriber
  of an artifact, enforcing RBAC via ``artifact.view`` permission or
  conversation membership before granting access.
- ``ARTIFACT_UNSUBSCRIBE`` (61): remove the subscription.
- ``ARTIFACT_OP`` (62): validate the op payload shape, persist it to the
  ordered ``artifact_ops`` log, and relay the op to the artifact's other
  subscribers. Transient op types (cursor / presence / snapshot requests) are
  relayed but never persisted.

Delivery reuses the existing dispatcher send path and the per-connection rate
limit (no new rate-limit mechanism is introduced).
"""

import asyncio
from typing import Optional, Dict, Any, Tuple, TYPE_CHECKING

import src.api as api
import utils.config as config
import utils.logger as logger

from src.api.websocket.boundaries import (
    bounded_batch,
    parse_snowflake,
    payload_size,
)
from src.core.security.hardening import bounded_int
from src.api.websocket.opcodes import GatewayCloseCode
from src.api.websocket.connection import Connection
from src.api.websocket.artifacts import (
    cap_snapshot_payload,
    get_artifact_subscription_registry,
    prune_unauthorized_subscriptions,
    relay_artifact_op,
    send_artifact_ack,
    send_artifact_op_rejected,
    send_artifact_sync,
)
from src.core.artifacts.repository import (
    get_artifact,
    get_artifact_gate_scope,
)
from src.core.artifacts.capabilities import (
    artifact_type_capability,
    capability_allows_artifact,
)
from src.core.artifacts.revision import payload_revision
from src.core.database.cache.request_local import coalesced_cache_get

if TYPE_CHECKING:
    from src.api.websocket.dispatcher import GatewayDispatcher


#: Payload keys a client may use to claim a scope for an artifact opcode.
#: The artifact's stored row is the only authority for its scope; a claim that
#: disagrees is rejected so a caller cannot pivot from a server/conversation
#: it can access to one it cannot (cross-server artifact attack).
SCOPE_CLAIM_KEYS = ("server_id", "guild_id", "channel_id", "conversation_id")


def scope_claims_match(data: Optional[Dict[str, Any]], artifact: Any) -> bool:
    """Whether every client-supplied scope claim agrees with ``artifact``.

    Absent claims are fine — the client may simply not send them. A present
    claim must be a valid snowflake equal to the artifact's stored scope; a
    missing/forbidden artifact never matches. ``server_id`` and its legacy
    alias ``guild_id`` both map to the artifact's server.
    """
    if artifact is None:
        return False
    if not isinstance(data, dict):
        return True
    for key in SCOPE_CLAIM_KEYS:
        if key not in data or data[key] is None:
            continue
        try:
            claimed = parse_snowflake(data[key], key)
        except (ValueError, TypeError):
            return False
        actual = getattr(
            artifact, "server_id" if key in ("server_id", "guild_id") else key, None
        )
        if actual is None or claimed != int(actual):
            return False
    return True


#: Request-local key prefix for the artifact capability gate. The suffix is a
#: closed capability name (``artifact_type_capability``), so the key space is
#: bounded and never carries a user id or artifact id.
_ARTIFACT_CAPABILITY_KEY = "artifact-capability:"


def _artifact_capability_usable(artifact_type: Any) -> bool:
    """Resolve one artifact capability gate per request, not per artifact.

    ``_has_artifact_access`` passes an explicit artifacts config snapshot to
    ``capability_allows_artifact``; that path deliberately bypasses
    ``get_capability``'s process-wide cache (see ``get_capability``). A
    WebSocket re-authorization pass checks every live subscription, so a
    connection holding many artifacts of the same type used to re-run the
    full config/license evaluation once per artifact for the identical
    verdict. Coalesce that verdict in the request-local store: the result is
    a boolean (immutable), the key is the closed capability vocabulary, and
    the store's freshness window/scope guarantee nothing outlives the ASGI
    request. Different artifact types that map to the same capability share
    one verdict, which is exactly how the evaluator itself behaves.
    """
    feature = artifact_type_capability(artifact_type)
    return bool(
        coalesced_cache_get(
            f"{_ARTIFACT_CAPABILITY_KEY}{feature}",
            loader=lambda: capability_allows_artifact(
                artifact_type, config.get("artifacts", {}) or {}
            ),
        )
    )


class ArtifactHandler:
    """Handles artifact-related real-time opcodes.

    Manages subscribe/unsubscribe of artifact subscriptions and relays ops
    between subscribers. Snapshot delivery fetches live artifact data from
    the repository.
    """

    #: Set by the gateway fan-out (PERF-38) with the single event-wide
    #: capability verdict; unset for direct callers, which evaluate it once
    #: per request instead.
    _event_capability_verdict: Optional[bool] = None

    def __init__(self) -> None:
        self._registry = get_artifact_subscription_registry()

    def _has_artifact_access(
        self,
        connection: Connection,
        artifact: Any,
        permission: str = "artifact.view",
    ) -> bool:
        """Return whether an authenticated connection may access an artifact.

        ``ARTIFACT_OP`` passes ``artifact.edit`` explicitly; viewing an
        artifact must never implicitly grant mutation rights.
        """
        if not connection.user_id or artifact is None:
            return False
        # PERF-38: the capability verdict is a property of the artifact type
        # and the global config, not of the viewer. A gateway fan-out resolves
        # it once per event and stamps it on the checker instance; each
        # per-viewer scope check then reuses that verdict instead of
        # re-evaluating the capability for every recipient. Direct callers
        # (subscribe / re-authorization / federation) leave it unset and keep
        # the request-local coalesced evaluation below. A false verdict denies.
        verdict = getattr(self, "_event_capability_verdict", None)
        if verdict is None:
            verdict = _artifact_capability_usable(artifact.artifact_type)
        if not verdict:
            return False

        server_id = artifact.server_id
        conversation_id = artifact.conversation_id
        if server_id is not None:
            servers_mod = api.get_servers()
            if servers_mod is None:
                return False
            from src.core.servers.exceptions import PermissionDeniedError

            try:
                servers_mod.require_permission(
                    connection.user_id, server_id, permission
                )
            except PermissionDeniedError:
                return False
            return True

        if conversation_id is not None:
            messaging_mod = api.get_messaging()
            if messaging_mod is None:
                return False
            try:
                return bool(
                    messaging_mod.is_participant(conversation_id, connection.user_id)
                )
            except Exception:
                return False

        # ``get_artifact`` copies ``author_id`` verbatim from the
        # authoritative ``artifacts.author_id`` column. Only a genuine int
        # id may attest personal-artifact ownership: a coercible value
        # (7.0, True, "7") would compare equal to a different caller's
        # genuine integer id and grant that stranger view/edit/relay
        # authority over somebody else's artifact on the gateway
        # (opcodes 60/62 and every subscription re-authorization pass).
        # ``type()`` (not ``isinstance``) also rejects bool. The defensive
        # ``getattr`` tolerates an artifact row missing the attribute.
        author_id = getattr(artifact, "author_id", None)
        if type(author_id) is not int or type(connection.user_id) is not int:
            return False
        return author_id == connection.user_id

    def reauthorize_subscriptions(self, connection: Connection) -> list:
        """Re-check *every* live subscription of this connection right now.

        The subscribe-time permission check is a point-in-time decision: a
        role/permission or conversation grant may be revoked while the socket
        stays open. Every artifact opcode calls this first so a revoked grant
        drops the stale subscription before the op can use it as a routing
        hint (relays independently re-check recipients, this removes the
        subscription itself so it cannot linger). Fails closed: a missing DB
        or a raising permission check prunes the subscription.
        """
        if not getattr(connection, "is_authenticated", False) or not connection.user_id:
            return []

        def _authorized(artifact_id: int) -> bool:
            db = api.get_db()
            # This gate reads only existence, scope, owner and type. The full
            # artifact row (with its potentially large payload JSON) is not
            # needed and must not be parsed for every held subscription.
            artifact = (
                get_artifact_gate_scope(db, artifact_id) if db is not None else None
            )
            return artifact is not None and self._has_artifact_access(
                connection, artifact, "artifact.view"
            )

        try:
            revoked = prune_unauthorized_subscriptions(
                self._registry,
                connection.connection_id,
                connection.user_id,
                _authorized,
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug(f"Artifact subscription re-authorization failed: {exc}")
            return []
        if revoked:
            logger.debug(
                f"Pruned {len(revoked)} no-longer-authorized artifact "
                f"subscriptions for connection {connection.connection_id}"
            )
        return revoked

    async def handle_artifact_subscribe(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
        dispatcher: Any = None,
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle ARTIFACT_SUBSCRIBE opcode."""
        if not connection.is_authenticated:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        # Re-authorize every subscription this connection still holds before
        # acting: a permission revoked since subscribe time must take effect
        # on this op, not wait for reconnect.
        self.reauthorize_subscriptions(connection)

        if not data:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        artifact_id = data.get("artifact_id")
        if artifact_id is None:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        try:
            artifact_id = parse_snowflake(artifact_id, "artifact_id")
        except (ValueError, TypeError):
            logger.warning(f"Invalid artifact_id in subscribe: {artifact_id!r}")
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        if not connection.user_id:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        db = api.get_db()
        artifact = get_artifact(db, artifact_id) if db else None

        # RBAC: verify the caller has read access to the artifact's scope.
        # Never register a subscription for an unknown artifact. Otherwise a
        # later artifact with the same id could inherit an unauthorized stale
        # subscription.
        #
        # A missing or forbidden artifact must NOT close the gateway: closing
        # with NOT_AUTHENTICATED (4003) makes clients believe their session
        # died and re-authenticate in a loop (fresh ticket → identify →
        # resubscribe → closed again). Auth already succeeded above; deny the
        # subscription only and keep the connection alive.
        if artifact is None:
            logger.warning(
                f"User {connection.user_id} subscribed to unknown artifact {artifact_id}; ignoring"
            )
            return None, None, None
        if not scope_claims_match(data, artifact):
            logger.warning(
                f"Scope claim mismatch for artifact {artifact_id}; ignoring subscribe"
            )
            return None, None, None
        if not self._has_artifact_access(connection, artifact):
            logger.debug(
                f"User {connection.user_id} denied access to artifact {artifact_id}; "
                "ignoring subscribe"
            )
            return None, None, None

        if not self._registry.subscribe(
            connection.user_id, artifact_id, connection.connection_id
        ):
            logger.warning(
                f"Connection {connection.connection_id} exhausted its artifact "
                f"subscription budget; subscribe ignored"
            )
            return None, None, None
        logger.debug(f"User {connection.user_id} subscribed to artifact {artifact_id}")

        # L36: a payload can reach ~1 MB; cap what the gateway ships to a
        # late joiner. Oversized payloads are omitted from the sync frame
        # (flagged) so the client fetches the body over REST instead of the
        # server pushing N x 1 MB frames for N concurrent joins.
        snapshot, snapshot_truncated = cap_snapshot_payload(artifact.payload or {})

        # Replay the artifact's persisted ops so a late joiner can catch up on
        # changes that happened while it was offline. The client may hint at
        # ``base_seq`` (the last op seq it already applied) to skip history.
        ops: list = []
        base_seq = data.get("base_seq") or 0
        try:
            base_seq = bounded_int(
                base_seq, "base_seq", minimum=0, maximum=2**63 - 1, default=0
            )
        except (TypeError, ValueError):
            base_seq = 0
        if api.get_db() is not None:
            try:
                from src.core.artifacts.manager import ArtifactManager

                manager = ArtifactManager(
                    api.get_db(), config.get("artifacts", {}) or {}
                )
                ops = manager.list_ops(
                    artifact_id, after_seq=base_seq, limit=bounded_batch(500)
                )
            except Exception as e:
                logger.debug(f"Failed to load artifact ops for replay: {e}")

        rate_limit_per_minute = getattr(dispatcher, "_rate_limit_per_minute", None)
        try:
            sent = await send_artifact_sync(
                connection,
                artifact_id,
                snapshot,
                ops=ops,
                rate_limit_per_minute=rate_limit_per_minute,
                snapshot_truncated=snapshot_truncated,
                rev=getattr(artifact, "rev", 0),
            )
            if not sent:
                # The sync was rejected (rate limit or send failure): do not
                # leave a half-registered subscription behind that would
                # silently miss later deltas.
                self._registry.unsubscribe(
                    connection.user_id, artifact_id, connection.connection_id
                )
        except Exception as e:
            logger.debug(f"Failed to send artifact sync: {e}")
            self._registry.unsubscribe(
                connection.user_id, artifact_id, connection.connection_id
            )

        return None, None, None

    async def handle_artifact_unsubscribe(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle ARTIFACT_UNSUBSCRIBE opcode."""
        if not connection.is_authenticated:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        self.reauthorize_subscriptions(connection)

        if not data:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        artifact_id = data.get("artifact_id")
        if artifact_id is None:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        try:
            artifact_id = parse_snowflake(artifact_id, "artifact_id")
        except (ValueError, TypeError):
            logger.warning(f"Invalid artifact_id in unsubscribe: {artifact_id!r}")
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        if not connection.user_id:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        # Unsubscribing is self-scoped, so it must still work for a deleted
        # artifact (stale-subscription cleanup). But a client that *claims* a
        # scope must not be able to pivot the request to a different server:
        # any scope claim must match the artifact's stored row.
        if any(data.get(key) is not None for key in SCOPE_CLAIM_KEYS):
            db = api.get_db()
            artifact = get_artifact(db, artifact_id) if db else None
            if not scope_claims_match(data, artifact):
                logger.warning(
                    f"Scope claim mismatch for artifact {artifact_id}; "
                    "ignoring unsubscribe"
                )
                return None, None, None

        self._registry.unsubscribe(
            connection.user_id, artifact_id, connection.connection_id
        )
        logger.debug(
            f"User {connection.user_id} unsubscribed from artifact {artifact_id}"
        )
        return None, None, None

    async def handle_artifact_op(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
        dispatcher: "GatewayDispatcher",
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle ARTIFACT_OP opcode by relaying to other subscribers."""
        if not connection.is_authenticated:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        self.reauthorize_subscriptions(connection)

        if not data:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        artifact_id = data.get("artifact_id")
        op = data.get("op")
        if artifact_id is None or not isinstance(op, dict):
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        op_type = op.get("op_type")
        if not isinstance(op_type, str) or not op_type or len(op_type) > 64:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)
        # Preserve (and sanitize) the sender's ``client_id`` so the relay AND
        # the ack echo both carry it back. Clients use it to recognise their
        # own ops; without it every echo re-applies as a remote edit.
        raw_client_id = op.get("client_id")
        if raw_client_id is not None:
            normalized_client_id = str(raw_client_id)[:128]
            if normalized_client_id:
                op["client_id"] = normalized_client_id
        if payload_size(op) > 256 * 1024:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        try:
            artifact_id = parse_snowflake(artifact_id, "artifact_id")
        except (ValueError, TypeError):
            logger.warning(f"Invalid artifact_id in op: {artifact_id!r}")
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        if not connection.user_id:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        # The artifact must exist and the caller must have edit access. Do not
        # relay operations against placeholder ids. A missing or forbidden
        # artifact must not close the gateway with NOT_AUTHENTICATED — that
        # would trap clients in an auth reconnect loop for a resource-level
        # denial. Drop the op instead; the connection stays alive.
        db = api.get_db()
        artifact = get_artifact(db, artifact_id) if db else None
        if not scope_claims_match(data, artifact) or not self._has_artifact_access(
            connection, artifact, "artifact.edit"
        ):
            logger.debug(
                f"User {connection.user_id} op on artifact {artifact_id} denied or "
                "artifact unknown; dropping op"
            )
            return None, None, None

        # Rev guard: an ``edit`` op carrying a numeric ``rev`` that is OLDER
        # than the artifact's committed revision is stale — a concurrent write
        # already landed. Persisting or relaying it would pollute the ops log
        # with superseded full-content edits and let peers re-apply them;
        # reject it instead and tell the sender to re-fetch/re-base. Ops
        # without a numeric rev (strokes, cursors, PlexiScribe deltas, or the
        # equal-rev echo of this tab's own just-committed write) pass through.
        op_rev = payload_revision(op)
        if (
            artifact is not None
            and op_type == "edit"
            and op_rev is not None
            and op_rev < int(getattr(artifact, "rev", 0) or 0)
        ):
            logger.debug(
                f"User {connection.user_id} stale edit op (rev {op_rev} < "
                f"{artifact.rev}) on artifact {artifact_id}; rejecting"
            )
            try:
                await send_artifact_op_rejected(
                    connection,
                    artifact_id,
                    op,
                    current_rev=int(getattr(artifact, "rev", 0) or 0),
                    rate_limit_per_minute=getattr(
                        dispatcher, "_rate_limit_per_minute", None
                    ),
                )
            except Exception as e:  # pragma: no cover - defensive
                logger.debug(f"Failed to send artifact op rejection: {e}")
            return None, None, None

        # Persist the op to the ordered ops log so it survives the relay and
        # can be replayed to late joiners. Persistence is best-effort: a
        # storage failure must never break the live fan-out, and transient op
        # types (cursor, presence, snapshot requests) are skipped. Non-existent
        # artifacts are skipped by ``append_artifact_op`` itself.
        seq: Optional[int] = None
        if artifact is not None:
            try:
                from src.core.artifacts.manager import ArtifactManager

                manager = ArtifactManager(
                    api.get_db(), config.get("artifacts", {}) or {}
                )
                seq = await asyncio.to_thread(
                    manager.append_op,
                    artifact_id,
                    op.get("op_type") or "op",
                    connection.user_id,
                    op,
                )
            except Exception as e:
                logger.warning(f"Failed to persist artifact op for {artifact_id}: {e}")

        # Relay to the artifact's other subscribers, carrying the
        # server-assigned seq. Exclude only the ORIGINATING connection, not
        # the whole user: a second tab of the same user is a distinct
        # subscriber (own per-tab client_id) and must receive the relay or
        # its optimistic state diverges until reload. The originating
        # connection is acknowledged separately below.
        try:
            await relay_artifact_op(
                dispatcher=dispatcher,
                artifact_id=artifact_id,
                op=op,
                actor_id=connection.user_id,
                exclude_connection_id=connection.connection_id,
                seq=seq,
            )
        except Exception as e:
            logger.warning(f"Failed to relay artifact op: {e}")

        # Acknowledge the actor with the assigned seq so it can commit its
        # optimistic local op (OT). Transient ops (seq is None) are skipped.
        if seq is not None:
            try:
                await send_artifact_ack(
                    connection,
                    artifact_id,
                    op,
                    seq,
                    rate_limit_per_minute=getattr(
                        dispatcher, "_rate_limit_per_minute", None
                    ),
                )
            except Exception as e:
                logger.debug(f"Failed to ack artifact op for {artifact_id}: {e}")

        return None, None, None
