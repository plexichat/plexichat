"""
Artifacts manager - Business logic for the artifacts feature.

Wraps the repository (DB access) and the artifacts config to provide a clean
facade for creating, listing, retrieving, updating, and deleting artifacts, as
well as retroactively converting an existing upload/attachment into an artifact.

This group is intentionally self-contained: it contains no routes, no websocket
handlers, and no voice-specific call logic (those are introduced by later
groups). Permission/visibility checks are performed by the route layer.
"""

import threading
from typing import Any, Dict, List, Optional, Union

import utils.config as config
import utils.logger as logger
from src.core.base import BaseManager, SnowflakeID
from src.core.security.hardening import bounded_int, parse_id
from .models import (
    Artifact,
    ArtifactType,
    ArtifactStatus,
)
from .repository import (
    create_artifact,
    get_artifact,
    get_artifacts_by_ids,
    update_artifact,
    delete_artifact,
    list_artifacts,
    count_artifacts,
)

# Upload conversion starts lifecycle work (notifications, participant lookups)
# and writes rows. Cap how many conversions may be in flight process-wide so a
# burst of retroactive-convert requests cannot fan out into unbounded work.
_MAX_INFLIGHT_CONVERSIONS = 8
_MAX_CONVERSION_BATCH = 100
_CONVERSION_SLOTS = threading.BoundedSemaphore(_MAX_INFLIGHT_CONVERSIONS)

# Page bounds enforced at the manager boundary. The HTTP routes clamp their own
# query parameters, but ``list_with_filters`` is also called directly by suite
# feeds, selftest and other internal callers that hand over a filters dict.
# The repository interpolates ``limit``/``offset`` into ``LIMIT ? OFFSET ?`` and
# only defaults an *omitted* limit: SQLite reads ``LIMIT -1`` as *unlimited*,
# so a negative (or arbitrarily large) value reaching it would turn one bounded
# page into a full-table read. Clamp every caller here, at the shared choke
# point, so no caller can bypass the page contract.
_MAX_LIST_LIMIT = 2000
_MAX_LIST_OFFSET = 10_000_000

# Sentinel distinguishing "caller did not supply a value" from an explicit
# ``None`` (which is a legitimate retention/participant-list value).
_UNSET = object()


class ArtifactManager(BaseManager):
    """Manager for artifact domain logic."""

    def __init__(self, db, config: Optional[Dict[str, Any]] = None) -> None:
        """
        Initialize the artifacts manager.

        Args:
            db: Database instance (must be connected).
            config: Optional artifacts config dict. When omitted the config is
                loaded via ``utils.config.get("artifacts", {})``.
        """
        # BaseManager expects an auth_module argument; we only need the db.
        super().__init__(db, None)
        self._artifacts_config = config if config is not None else {}

    # === Retention helpers ===

    def compute_expires_at(
        self,
        retention_days: Optional[int],
        created_at: int,
    ) -> Optional[int]:
        """Compute an expiry timestamp (ms) from a retention period in days.

        Returns ``None`` when ``retention_days`` is ``None`` (no expiry) or not
        a positive number, so callers can distinguish "never expires" from a
        concrete timestamp.
        """
        if retention_days is None:
            return None
        try:
            days = int(retention_days)
        except (TypeError, ValueError):
            return None
        if days <= 0:
            return None
        seconds_per_day = 86400
        return created_at + days * seconds_per_day * 1000

    def _resolve_retention_days(
        self,
        retention_policy: Any,
        server_id: Optional[SnowflakeID],
    ) -> Optional[int]:
        """Resolve the effective retention period (days) for a new artifact.

        Priority:
        1. An explicit per-artifact ``retention_policy`` carrying ``days``.
        2. A per-server override (when ``allow_per_server_override`` is set and
           the server config provides ``retention_days``).
        3. The global ``default_retention_days`` (``None`` => no expiry).
        """
        artifacts_cfg = self._artifacts_config or {}
        if not artifacts_cfg:
            artifacts_cfg = config.get("artifacts", {}) or {}

        days: Optional[int] = None

        if isinstance(retention_policy, dict):
            policy_days = retention_policy.get("days")
            if policy_days is not None:
                days = policy_days
        elif isinstance(retention_policy, (int, float, str)):
            try:
                days = int(retention_policy)
            except (TypeError, ValueError):
                days = None

        if days is None:
            allow_override = artifacts_cfg.get("allow_per_server_override", False)
            if allow_override and server_id is not None:
                db_override = self.get_server_retention_days(server_id)
                if db_override is not None:
                    days = db_override
                else:
                    servers = artifacts_cfg.get("servers", {}) or {}
                    server_cfg = servers.get(str(server_id)) or servers.get(server_id)
                    if (
                        isinstance(server_cfg, dict)
                        and server_cfg.get("retention_days") is not None
                    ):
                        days = server_cfg.get("retention_days")

        if days is None:
            days = artifacts_cfg.get("default_retention_days")
        if days is None:
            # License-free evaluation mode makes suite/artifact content
            # ephemeral: fall back to the evaluation retention window so new
            # artifacts are auto-purged by the retention cleanup job.
            from .capabilities import evaluation_ttl_days

            days = evaluation_ttl_days(artifacts_cfg)

        return days

    # === Per-server retention override (server_artifact_settings) ===

    def get_server_retention_days(self, server_id: SnowflakeID) -> Optional[int]:
        """Return the per-server retention override for ``server_id``.

        Reads from the ``server_artifact_settings`` table (migration 048).
        Returns ``None`` when no override row exists, so callers fall back to
        the global ``default_retention_days``.
        """
        from .repository import get_server_retention_days as _get

        if self._db is None or server_id is None:
            return None
        return _get(self._db, server_id)

    def set_server_retention_days(
        self, server_id: SnowflakeID, retention_days: Optional[int]
    ) -> None:
        """Create, update, or clear the per-server retention override.

        ``retention_days=None`` clears the override so the server reverts to the
        global default.
        """
        from .repository import set_server_retention_days as _set

        if self._db is None or server_id is None:
            raise ValueError("db and server_id are required")
        _set(self._db, server_id, retention_days)
        # Existing artifacts that inherit retention (no explicit policy) must
        # follow the new server override immediately. Explicit per-artifact
        # policies remain authoritative.
        inherited = (
            self._db.fetch_all(
                "SELECT id, created_at FROM artifacts "
                "WHERE server_id = ? AND retention_policy IS NULL",
                (server_id,),
            )
            or []
        )
        effective_days = self._resolve_retention_days(None, server_id)
        for row in inherited:
            self._db.execute(
                "UPDATE artifacts SET expires_at = ?, updated_at = ? WHERE id = ?",
                (
                    self.compute_expires_at(effective_days, int(row["created_at"])),
                    self._get_timestamp(),
                    int(row["id"]),
                ),
            )

    # === CRUD ===

    def create(
        self,
        conversation_id: Optional[SnowflakeID],
        author_id: SnowflakeID,
        artifact_type: ArtifactType,
        title: str,
        summary: Optional[str] = None,
        channel_id: Optional[SnowflakeID] = None,
        server_id: Optional[SnowflakeID] = None,
        status: ArtifactStatus = ArtifactStatus.COMPLETED,
        recorded: bool = False,
        has_transcript: bool = False,
        payload: Optional[Dict[str, Any]] = None,
        retention_policy: Any = None,
        license_feature: Optional[str] = None,
        emit_event: bool = True,
        _resolved_retention_days: Any = _UNSET,
    ) -> Artifact:
        """Create and persist a new artifact with a fresh Snowflake id.

        ``_resolved_retention_days`` is an internal batching hook: a bulk
        conversion resolves retention once for the whole batch and passes the
        result here instead of repeating the per-server DB lookup per row.
        """
        created_at = self._get_timestamp()
        retention_days = (
            self._resolve_retention_days(retention_policy, server_id)
            if _resolved_retention_days is _UNSET
            else _resolved_retention_days
        )
        expires_at = self.compute_expires_at(retention_days, created_at)

        artifact = Artifact(
            id=self._generate_id(),
            conversation_id=conversation_id,
            channel_id=channel_id,
            server_id=server_id,
            author_id=author_id,
            artifact_type=artifact_type,
            title=title,
            summary=summary,
            status=status,
            recorded=recorded,
            has_transcript=has_transcript,
            payload=payload or {},
            created_at=created_at,
            updated_at=created_at,
            retention_policy=retention_policy,
            expires_at=expires_at,
            license_feature=license_feature,
        )
        created = create_artifact(self._db, artifact)
        if emit_event:
            self._emit_lifecycle_event("create", created)
        return created

    def get(self, artifact_id: SnowflakeID) -> Optional[Artifact]:
        """Fetch a single artifact by id."""
        return get_artifact(self._db, artifact_id)

    def update(
        self,
        artifact_id: SnowflakeID,
        emit_event: bool = True,
        expected_rev: Optional[int] = None,
        **fields: Any,
    ) -> Optional[Artifact]:
        """Update an artifact's mutable fields and retention deadline.

        ``expected_rev`` enables optimistic concurrency: when provided the row
        is only updated if its current ``rev`` matches, and the revision is
        advanced atomically in the same statement. Returns ``None`` when the
        artifact is missing OR the revision has already moved on.
        """
        existing = get_artifact(self._db, artifact_id)
        if existing is None:
            return None

        # Retention is derived data. Recompute it whenever the policy changes;
        # otherwise changing a policy leaves the old expiry in force forever.
        if "retention_policy" in fields:
            policy = fields["retention_policy"]
            if policy is None:
                fields["expires_at"] = None
            else:
                days = self._resolve_retention_days(policy, existing.server_id)
                fields["expires_at"] = self.compute_expires_at(
                    days, existing.created_at
                )

        fields.setdefault("updated_at", self._get_timestamp())
        updated = update_artifact(
            self._db, artifact_id, expected_rev=expected_rev, **fields
        )
        if updated is not None and emit_event:
            self._emit_lifecycle_event("update", updated)
        return updated

    def delete(
        self,
        artifact_id: SnowflakeID,
        purge_media: bool = True,
        emit_event: bool = True,
        purging_user_id: Optional[SnowflakeID] = None,
        *,
        expected_expires_at: Optional[int] = None,
        expected_rev: Optional[int] = None,
    ) -> bool:
        """Delete an artifact row plus its cascade-linked rows.

        Removes the metadata row, the ordered operations log (``artifact_ops``),
        and linked ``voice_calls`` rows. When ``purge_media`` is set, any media
        files referenced by the artifact payload (e.g. voice-call recordings)
        are soft-deleted through the media module as a best-effort cleanup AFTER
        the row deletion has succeeded — a failed delete must never strand
        broken playback references on a still-live artifact. Media errors never
        fail the delete.

        ``expected_expires_at`` / ``expected_rev`` are the retention purge's
        claim guards: when either is supplied the delete proceeds only while
        the fetched row still carries the snapshot expiry and claimed
        revision, and the guarded row delete restates them in SQL. A sibling
        that refreshed the row's retention (new ``expires_at`` via a policy
        update or a per-server override) after the purge's snapshot therefore
        keeps its row, its cascade children and its media — no Sum workbook
        purge or media cleanup runs for a row this delete did not win.
        Malformed guard values fail closed.

        Returns ``True`` when the metadata row was removed.
        """
        if expected_expires_at is not None and (
            isinstance(expected_expires_at, bool)
            or not isinstance(expected_expires_at, int)
        ):
            return False
        if expected_rev is not None and (
            isinstance(expected_rev, bool) or not isinstance(expected_rev, int)
        ):
            return False
        artifact = None
        try:
            artifact = get_artifact(self._db, artifact_id)
        except Exception:  # pragma: no cover - defensive
            artifact = None
        if artifact is not None and (
            expected_expires_at is not None or expected_rev is not None
        ):
            if (
                expected_expires_at is not None
                and artifact.expires_at != expected_expires_at
            ):
                return False
            if expected_rev is not None and artifact.rev != expected_rev:
                return False
        sum_purged = False
        sum_workbook_pending = False
        if artifact is not None and artifact.artifact_type == ArtifactType.SUM:
            if expected_expires_at is not None or expected_rev is not None:
                # Guarded (retention) path: only VALIDATE the Sum link
                # here (read-only), never purge yet. The destructive
                # workbook purge is deferred until below, after the
                # guarded row delete provably won the row. Purging first
                # deleted the workbook blobs -- and, via Sum's own
                # unguarded internal artifact delete, the artifact row --
                # even when a sibling refresh landing after the guard
                # check above had already invalidated this snapshot, so
                # the guarded delete then correctly affected zero rows
                # while the refreshed artifact's workbook was already gone.
                sum_workbook_pending = (
                    self._resolve_sum_workbook_id(artifact) is not None
                )
            else:
                sum_purged = self._purge_sum_workbook(artifact)
        # L3: the metadata row must be gone before reporting success.
        # The repository DELETE checks cursor.rowcount (>0 means exactly the
        # one targeted row was removed); a concurrent second delete matches
        # zero rows and returns False. A successful SUM workbook purge removes
        # the artifact row in Sum's own transaction, so verify it disappeared
        # (falling back to a direct delete if it is still present).
        if sum_purged:
            try:
                still_present = get_artifact(self._db, artifact_id) is not None
            except Exception:  # pragma: no cover - defensive
                still_present = False
            if still_present:
                deleted = delete_artifact(
                    self._db,
                    artifact_id,
                    expected_expires_at=expected_expires_at,
                    expected_rev=expected_rev,
                )
            else:
                deleted = True
        else:
            deleted = delete_artifact(
                self._db,
                artifact_id,
                expected_expires_at=expected_expires_at,
                expected_rev=expected_rev,
            )
        if deleted and sum_workbook_pending:
            # The guarded delete removed the artifact row, so this caller
            # owns the linked workbook now: purge its blobs/metadata with
            # ``purge_artifact=False`` (the row is already gone). A purge
            # failure here cannot resurrect the row -- Sum restores its
            # blobs on failure and the orphaned workbook is logged for a
            # later sweep -- so it must not turn the won delete into a
            # failure. A losing guarded delete never reaches this point.
            try:
                self._purge_sum_workbook(artifact, purge_artifact=False)
            except Exception as exc:
                logger.error(
                    "Sum workbook purge after artifact delete failed for "
                    f"artifact {artifact.id}: {exc}"
                )
        if deleted and artifact is not None:
            if purge_media:
                # L3: media cleanup is best-effort and runs only after the
                # confirmed row delete; media errors never fail the delete.
                try:
                    self._purge_artifact_media(artifact, purging_user_id)
                except Exception as exc:  # pragma: no cover - best-effort
                    logger.debug(
                        "Media purge failed for artifact %s: %s", artifact.id, exc
                    )
            if emit_event:
                self._emit_lifecycle_event("delete", artifact)
            self._audit_delete(artifact, purging_user_id)
        return deleted

    def _audit_delete(
        self, artifact: Artifact, actor_id: Optional[SnowflakeID]
    ) -> None:
        """Leave tamper-evident evidence of a successful artifact delete.

        ``delete`` is the shared core choke point: the REST route, retention
        cleanup and internal callers all reach it. Recording the privileged
        action here through the same dual file/DB admin audit sink the
        route-level export/upload paths now use closes the gap where a
        core-level delete erased an artifact without an attributable row.
        The sink binds ``actor_id`` to the identity the server authenticated
        for the request, so a caller cannot attribute the delete to somebody
        else; non-request callers keep the supplied (or ``system``) actor.

        Best effort: an audit failure must never turn a successful delete into
        a reported failure, but the failure is logged as a warning so the gap
        stays visible.
        """
        try:
            from src.core.admin.permissions import log_admin_action

            log_admin_action(
                self._db,
                # 0 is the audit sink's "no resolvable actor" id; the actor
                # column is an integer, not the "system" label.
                int(actor_id) if actor_id is not None else 0,
                "artifact.delete",
                "artifact",
                int(artifact.id),
                {
                    "artifact_type": getattr(
                        artifact.artifact_type, "value", artifact.artifact_type
                    )
                },
            )
        except Exception as exc:  # pragma: no cover - audit is best-effort
            from src.core.security.audit import safe_log_line

            logger.warning(safe_log_line("artifact.delete.audit_failed", exc))

    @staticmethod
    def _events_enabled() -> bool:
        """Whether lifecycle events are wired up in this process."""
        try:
            from src.core import events

            return bool(events.is_setup())
        except Exception:  # pragma: no cover - defensive
            return False

    @staticmethod
    def _event_user_ids(conversation_id: Optional[SnowflakeID]) -> Optional[List[int]]:
        """Resolve the participant list for a conversation's lifecycle events."""
        if conversation_id is None:
            return None
        try:
            import src.api as api_mod

            messaging = api_mod.get_messaging()
            if messaging is not None:
                # SECURITY: get_participant_ids() returns the raw
                # msg_participants.user_id projection with no type filtering.
                # int() laundering of a malformed-but-coercible value
                # ("07"->7, 7.9->7, " 8 "->8, True->1) would hand the artifact
                # lifecycle event fan-out a recipient that was never a genuine
                # participant. events.dispatch(user_ids=...) consumes this list
                # verbatim as "who gets this", so this is the sole audience gate.
                # type() also rejects bool; genuine integer ids are preserved.
                return [
                    uid
                    for uid in messaging.get_participant_ids(conversation_id)
                    if type(uid) is int
                ]
        except Exception as exc:  # pragma: no cover - best-effort
            logger.debug("Artifact event participant lookup failed: %s", exc)
        return None

    def _emit_lifecycle_event(
        self,
        action: str,
        artifact: Artifact,
        user_ids: Any = _UNSET,
    ) -> None:
        """Best-effort dispatch of a typed artifact lifecycle event.

        ``user_ids`` can be supplied by a batch caller that already resolved
        the participants once; otherwise it is looked up here as before.
        """
        try:
            from src.core import events
            from src.core.events.models import Event
            from src.core.events.types import EventType

            if not events.is_setup():
                return
            event_type = {
                "create": EventType.ARTIFACT_CREATE,
                "update": EventType.ARTIFACT_UPDATE,
                "delete": EventType.ARTIFACT_DELETE,
            }[action]
            event = Event(
                event_type=event_type,
                data={
                    "artifact_id": str(artifact.id),
                    "artifact_type": artifact.artifact_type.value,
                    "status": artifact.status.value,
                    "title": artifact.title,
                    # The participant list is a snapshot resolved before the
                    # send. Stamp the author so the dispatcher's LIVE block
                    # re-check can withhold this private frame from a party
                    # who blocked the author (or was blocked by them).
                    "user_id": str(artifact.author_id)
                    if artifact.author_id is not None
                    else None,
                },
                server_id=artifact.server_id,
                channel_id=artifact.channel_id,
            )
            if user_ids is _UNSET:
                user_ids = self._event_user_ids(artifact.conversation_id)
            # SECURITY: an unresolved participant audience must NEVER be handed
            # to events.dispatch as ``None``. The EventRouter treats ``None``
            # as "route by scope", and a server-scoped artifact event is then
            # widened to every member of the server -- including users who
            # never participated in the conversation, who receive the private
            # artifact title in the payload. Fail closed: no verifiable
            # audience means no recipients.
            if user_ids is None:
                user_ids = []
            events.dispatch(
                event,
                user_ids=user_ids,
                server_id=(int(artifact.server_id) if artifact.server_id else None),
                channel_id=(int(artifact.channel_id) if artifact.channel_id else None),
            )
        except Exception as exc:  # lifecycle events must not break persistence
            logger.debug("Artifact lifecycle event failed: %s", exc)

    # === Collaborative ops log ===

    def append_op(
        self,
        artifact_id: SnowflakeID,
        op_type: str,
        actor_id: Optional[int],
        data: Any,
    ) -> Optional[int]:
        """Persist a realtime op to the artifact's ops log.

        Returns the assigned ``seq`` or ``None`` when persistence was skipped
        (transient op type, missing artifact, or storage failure).
        """
        from .repository import append_artifact_op

        return append_artifact_op(self._db, artifact_id, op_type, actor_id, data)

    def list_ops(
        self,
        artifact_id: SnowflakeID,
        after_seq: int = 0,
        limit: int = 500,
    ) -> List[Dict[str, Any]]:
        """Return the artifact's persisted ops ordered by ``seq``.

        ``after_seq`` filters to ops strictly newer than that sequence, which
        lets a late joiner replay only what it has not yet seen.
        """
        from .repository import list_artifact_ops

        return list_artifact_ops(self._db, artifact_id, after_seq, limit)

    # === Media cleanup ===

    def _resolve_sum_workbook_id(self, artifact: Artifact) -> Optional[int]:
        """Validate the linked Sum workbook id/link without deleting anything.

        Returns the strict workbook id, or ``None`` when there is no linked
        workbook row (already purged, or Sum is unavailable on an install
        without Sum tables) and the artifact row can be removed without
        storage work. Raises ``ValueError`` for a missing/malformed
        ``workbook_id`` and ``RuntimeError`` for a mismatched/unowned link
        or an unavailable Sum manager on an install that has Sum tables:
        fail closed before any destructive step, exactly as the purge
        itself used to.
        """
        payload = artifact.payload or {}
        if not isinstance(payload, dict) or not payload.get("workbook_id"):
            # A SUM artifact without a valid link cannot be safely deleted:
            # the workbook metadata/blob may still exist but is no longer
            # discoverable for cleanup.
            raise ValueError("SUM artifact is missing its linked workbook_id")
        # ``workbook_id`` is user-editable artifact metadata and drives a
        # purge of a *different* workbook (plus its linked artifact). A
        # bare ``int()`` launders coercible tokens (PEP-515 underscores,
        # Unicode digits, bools, fractions, negatives, oversized values)
        # into a genuine id reaching the DB lookup and destructive purge.
        # Route it through the strict snowflake gate so malformed ids
        # raise and this cross-workbook cleanup fails closed.
        workbook_id = parse_id(payload["workbook_id"], "workbook_id")
        from src.core.suite import sum as sum_domain

        try:
            manager = sum_domain.get_manager()
            linked = manager._db.fetch_one(
                "SELECT artifact_id FROM sum_workbooks WHERE id = ?",
                (workbook_id,),
            )
        except RuntimeError:
            # Sum is optional on legacy installations. If Sum metadata exists,
            # fail closed rather than deleting the artifact identity while
            # leaving its external workbook blob behind. If table capability
            # cannot be checked, fail closed as well.
            try:
                has_sum_tables = self._db.table_exists("sum_workbooks")
            except AttributeError as exc:
                raise RuntimeError(
                    "Cannot verify Sum metadata tables for artifact cleanup"
                ) from exc
            if has_sum_tables:
                raise RuntimeError(
                    "Sum manager unavailable for linked workbook cleanup"
                )
            logger.debug("Sum manager unavailable during artifact cleanup")
            return None
        if not linked:
            # The workbook was already purged; the artifact row can still
            # be removed by this manager without attempting storage work.
            return None
        linked_artifact_id = linked.get("artifact_id")
        if linked_artifact_id is not None and int(linked_artifact_id) != int(
            artifact.id
        ):
            raise RuntimeError("SUM artifact/workbook link mismatch")
        if linked_artifact_id is None:
            # Do not delete an artifact while leaving an unowned workbook
            # behind. The link must be repaired before destructive cleanup.
            raise RuntimeError("SUM workbook has no owning artifact link")
        return workbook_id

    def _purge_sum_workbook(
        self, artifact: Artifact, purge_artifact: bool = True
    ) -> bool:
        """Erase the linked Sum workbook through its owning domain manager.

        ``purge_artifact=False`` is for callers that already removed the
        artifact row (the guarded retention delete): only the workbook
        blobs/metadata are purged, never a second artifact delete.
        """
        workbook_id = self._resolve_sum_workbook_id(artifact)
        if workbook_id is None:
            return False
        from src.core.suite import sum as sum_domain

        try:
            manager = sum_domain.get_manager()
            return bool(
                manager.purge_workbook_by_id(
                    workbook_id, purge_artifact=purge_artifact
                )
            )
        except RuntimeError:
            # Sum is optional on legacy installations. If Sum metadata exists,
            # fail closed rather than deleting the artifact identity while
            # leaving its external workbook blob behind. If table capability
            # cannot be checked, fail closed as well.
            try:
                has_sum_tables = self._db.table_exists("sum_workbooks")
            except AttributeError as exc:
                raise RuntimeError(
                    "Cannot verify Sum metadata tables for artifact cleanup"
                ) from exc
            if has_sum_tables:
                raise RuntimeError(
                    "Sum manager unavailable for linked workbook cleanup"
                )
            logger.debug("Sum manager unavailable during artifact cleanup")
            return False
        except Exception as exc:
            logger.error(
                "Failed to purge Sum workbook linked to artifact %s: %s",
                artifact.id,
                exc,
            )
            raise

    def _purge_artifact_media(
        self, artifact: Artifact, purging_user_id: Optional[SnowflakeID] = None
    ) -> None:
        """Best-effort soft-delete of media files referenced by the payload."""
        payload = artifact.payload or {}
        if not isinstance(payload, dict):
            return
        file_ids: List[int] = []
        if payload.get("recording_file_id"):
            file_ids.append(payload["recording_file_id"])
        for fid in payload.get("recording_file_ids") or []:
            file_ids.append(fid)
        if not file_ids:
            return
        media_module = self._get_media_module()
        if media_module is None or not hasattr(media_module, "delete_file"):
            return
        # The payload's file ids are attacker-controllable. Enforce the media
        # owner check against the actual deleter, never the artifact author: a
        # non-author with edit/delete rights can inject a victim's file id.
        owner_id = (
            int(purging_user_id)
            if purging_user_id is not None
            else int(artifact.author_id or 0)
        )
        for fid in file_ids:
            try:
                media_module.delete_file(owner_id, int(fid))
            except Exception as e:  # pragma: no cover - media is best-effort
                logger.debug(f"Media purge skipped for artifact {artifact.id}: {e}")

    @staticmethod
    def _get_media_module():
        try:
            import src.api as api_mod

            return api_mod.get_media()
        except Exception:  # pragma: no cover - defensive
            return None

    def list_with_filters(
        self,
        filters: Optional[Dict[str, Any]] = None,
        conversation_id: Optional[SnowflakeID] = None,
        server_id: Optional[Union[SnowflakeID, List[SnowflakeID]]] = None,
        channel_id: Optional[SnowflakeID] = None,
        author_id: Optional[SnowflakeID] = None,
    ) -> List[Artifact]:
        """List artifacts with validated filters.

        Scope arguments (conversation/server/channel/author) supplied here are
        merged into the filters; the route layer remains responsible for
        enforcing that the caller is actually allowed to see those scopes.
        """
        merged = dict(filters or {})
        # Clamp page bounds before they reach the repository's LIMIT/OFFSET.
        # ``None`` means "caller omitted the value" and is left for the
        # repository's bounded default; any explicit value is forced into a
        # safe, non-negative range (LIMIT -1 is unlimited in SQLite).
        if merged.get("limit") is not None:
            merged["limit"] = max(0, min(int(merged["limit"]), _MAX_LIST_LIMIT))
        if merged.get("offset") is not None:
            merged["offset"] = max(0, min(int(merged["offset"]), _MAX_LIST_OFFSET))
        if conversation_id is not None:
            merged["conversation_id"] = conversation_id
        if server_id is not None:
            merged["server_id"] = server_id
        if channel_id is not None:
            merged["channel_id"] = channel_id
        if author_id is not None:
            merged["author_id"] = author_id
        return list_artifacts(self._db, merged)

    def count(self, filters: Optional[Dict[str, Any]] = None) -> int:
        """Count artifacts matching the given filters."""
        return count_artifacts(self._db, filters or {})

    # === Upload conversion / retroactive artifact creation ===

    def convert_upload_to_artifact(
        self,
        attachment: Dict[str, Any],
        conversation_id: Optional[SnowflakeID],
        author_id: SnowflakeID,
        title: Optional[str] = None,
        artifact_type: ArtifactType = ArtifactType.UPLOAD,
        server_id: Optional[SnowflakeID] = None,
        channel_id: Optional[SnowflakeID] = None,
    ) -> Artifact:
        """Convert an existing upload/attachment into an artifact.

        The ``attachment`` dict carries the file metadata and must include at
        least an ``attachment_id`` (or ``id``) so the artifact can reference it.
        Optional keys ``filename``, ``content_type``, ``size``, and ``url`` are
        carried into the artifact ``payload``. This is the backend for the
        later "retroactive convert" client flow and intentionally does not
        couple to the media module.

        Returns the created artifact.

        Raises:
            ValueError: when the attachment size is unparseable ("invalid
                size") or exceeds the configured ``max_artifact_size_mb``.
        """
        with _CONVERSION_SLOTS:
            max_size_mb, max_size_bytes = self._bounded_size_from_config()
            return self._convert_one(
                attachment,
                conversation_id=conversation_id,
                author_id=author_id,
                title=title,
                artifact_type=artifact_type,
                server_id=server_id,
                channel_id=channel_id,
                max_size_mb=max_size_mb,
                max_size_bytes=max_size_bytes,
            )

    def _bounded_size_from_config(self) -> tuple:
        """Bound the configured cap, preferring the manager's explicit config."""
        max_size_mb = bounded_int(
            (self._artifacts_config or config.get("artifacts", {}) or {}).get(
                "max_artifact_size_mb", 200
            ),
            "max_artifact_size_mb",
            minimum=1,
            maximum=10240,
        )
        return max_size_mb, max_size_mb * 1024 * 1024

    def _convert_one(
        self,
        attachment: Dict[str, Any],
        *,
        conversation_id: Optional[SnowflakeID],
        author_id: SnowflakeID,
        title: Optional[str],
        artifact_type: ArtifactType,
        server_id: Optional[SnowflakeID],
        channel_id: Optional[SnowflakeID],
        max_size_mb: int,
        max_size_bytes: int,
        retention_days: Any = _UNSET,
        emit_event: bool = True,
    ) -> Artifact:
        """Validate and persist one conversion with pre-resolved limits."""
        attachment_id = attachment.get("attachment_id") or attachment.get("id")
        if attachment_id is None:
            raise ValueError("attachment must include an 'attachment_id' or 'id'")

        # L4: ``size`` may arrive as a string (form/JSON coercion); a raw
        # comparison would raise TypeError and surface as a 500. Coerce via
        # int() fail-closed: numeric strings are accepted, unparseable
        # values raise ValueError ("invalid size" -> 400), never 500.
        raw_size = attachment.get("size", 0)
        if raw_size is None:
            declared_size = 0
        else:
            try:
                declared_size = int(raw_size)
            except (TypeError, ValueError):
                raise ValueError("invalid size")
        if declared_size < 0:
            raise ValueError("invalid size")
        if declared_size > max_size_bytes:
            raise ValueError(f"Attachment exceeds maximum size of {max_size_mb} MB")

        payload: Dict[str, Any] = {
            "attachment_id": attachment_id,
            "filename": attachment.get("filename"),
            "content_type": attachment.get("content_type"),
            "size": attachment.get("size"),
            "url": attachment.get("url"),
        }
        if isinstance(attachment.get("metadata"), dict):
            payload["metadata"] = attachment["metadata"]

        display_title = title or attachment.get("filename") or f"Upload {attachment_id}"

        return self.create(
            conversation_id=conversation_id,
            author_id=author_id,
            artifact_type=artifact_type,
            title=display_title,
            summary=f"Converted from attachment {attachment_id}",
            channel_id=channel_id,
            server_id=server_id,
            recorded=False,
            has_transcript=False,
            payload=payload,
            emit_event=emit_event,
            _resolved_retention_days=retention_days,
        )

    def convert_uploads_to_artifacts(
        self,
        attachments: List[Dict[str, Any]],
        conversation_id: Optional[SnowflakeID],
        author_id: SnowflakeID,
        title: Optional[str] = None,
        artifact_type: ArtifactType = ArtifactType.UPLOAD,
        server_id: Optional[SnowflakeID] = None,
        channel_id: Optional[SnowflakeID] = None,
    ) -> List[Artifact]:
        """Convert a batch of uploads with shared, batched DB reads.

        Before, converting N attachments repeated the size/config lookup,
        per-server retention lookup, participant lookup for the lifecycle
        event, and a SELECT per created row. Here those reads are resolved
        once for the whole batch, the created ids are hydrated in a single
        ``IN (...)`` query, and the process-wide conversion semaphore bounds
        the work done by concurrent callers.
        """
        items = list(attachments)
        if len(items) > _MAX_CONVERSION_BATCH:
            raise ValueError(
                f"Cannot convert more than {_MAX_CONVERSION_BATCH} attachments at once"
            )
        if not items:
            return []

        with _CONVERSION_SLOTS:
            max_size_mb, max_size_bytes = self._bounded_size_from_config()
            retention_days = self._resolve_retention_days(None, server_id)
            event_user_ids = (
                self._event_user_ids(conversation_id)
                if self._events_enabled()
                else None
            )
            created_ids = []
            for attachment in items:
                artifact = self._convert_one(
                    attachment,
                    conversation_id=conversation_id,
                    author_id=author_id,
                    title=title,
                    artifact_type=artifact_type,
                    server_id=server_id,
                    channel_id=channel_id,
                    max_size_mb=max_size_mb,
                    max_size_bytes=max_size_bytes,
                    retention_days=retention_days,
                    emit_event=False,
                )
                created_ids.append(artifact.id)

        # One batched read resolves every created row instead of N selects.
        by_id = get_artifacts_by_ids(self._db, created_ids)
        converted = [by_id[int(artifact_id)] for artifact_id in created_ids]
        for artifact in converted:
            self._emit_lifecycle_event("create", artifact, user_ids=event_user_ids)
        return converted

    def get_feature_settings(
        self, server_id: SnowflakeID, feature: str
    ) -> Dict[str, str]:
        """Get all per-server setting overrides for a feature."""
        from .repository import get_feature_settings as _get

        if self._db is None or server_id is None:
            return {}
        return _get(self._db, server_id, feature)

    def set_feature_setting(
        self, server_id: SnowflakeID, feature: str, key: str, value: Optional[str]
    ) -> None:
        """Set or clear a single feature setting override for a server."""
        from .repository import set_feature_setting as _set

        if self._db is None or server_id is None:
            raise ValueError("db and server_id are required")
        _set(self._db, server_id, feature, key, value)

    def set_feature_settings_bulk(
        self, server_id: SnowflakeID, feature: str, settings: Dict[str, Optional[str]]
    ) -> Dict[str, str]:
        """Set multiple feature settings and return the effective result."""
        from .repository import set_feature_settings_bulk as _bulk

        if self._db is None or server_id is None:
            raise ValueError("db and server_id are required")
        return _bulk(self._db, server_id, feature, settings)
