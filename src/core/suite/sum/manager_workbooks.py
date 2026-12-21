"""Sum manager mixin: workbook lifecycle and upload validation (split from manager.py)."""

import base64
import os
import sqlite3
import tempfile
import time

from typing import Any, Dict, List, Optional, Tuple, cast

from .schema import (
    PLEXISUM_FORMAT_VERSION,
)
from .segments import SegmentEncoder
from ..boundaries import (
    MAX_WORKSPACE_PAYLOAD_BYTES,
    MAX_WORKSPACE_TITLE_LENGTH,
    bound_workspace_payload,
    validate_artifact_id,
    bound_workspace_text,
)
from .manager_protocol import SumManagerProtocol
from ._shared import (
    GRANT_ISSUER_ACTIVE_SQL,
    SumConflictError,
    SumNotFoundError,
    SumPermissionError,
    SumStorageError,
    SumValidationError,
)


class SumManagerWorkbooks(SumManagerProtocol):
    def create_workbook(
        self,
        user_id: int,
        title: str,
        scope: str = "personal",
        server_id: Optional[int] = None,
        template: bool = False,
    ) -> Dict[str, Any]:
        """Create an empty workbook (or a reusable template when ``template``)."""
        title = cast(
            str,
            bound_workspace_text(
                title,
                "title",
                max_length=MAX_WORKSPACE_TITLE_LENGTH,
                required=True,
                error_cls=SumValidationError,
            ),
        )
        scope = str(scope or "personal").strip().lower()
        if scope not in ("personal", "server"):
            raise SumValidationError("scope must be personal or server")
        if scope == "server" and server_id is None:
            raise SumValidationError("server_id is required for server workbooks")
        if scope == "personal" and server_id is not None:
            raise SumValidationError("personal workbooks cannot include server_id")
        if server_id is not None and not self._is_member(user_id, int(server_id)):
            raise SumPermissionError("You are not a member of this server")
        now = int(time.time() * 1000)
        workbook_id = self._generate_id()
        sheet_id = self._generate_id()

        handle = tempfile.NamedTemporaryFile(
            prefix="plexisum-new-", suffix=".plexisum", delete=False
        )
        handle.close()
        try:
            from .container import decode_container
            from .schema import create_workbook_file

            create_workbook_file(handle.name, workbook_id=workbook_id)
            with open(handle.name, "rb") as fh:
                container_data = fh.read()
            db_bytes, _, _ = decode_container(container_data)
            raw_handle = tempfile.NamedTemporaryFile(
                prefix="plexisum-raw-", suffix=".sqlite", delete=False
            )
            raw_handle.write(db_bytes)
            raw_handle.close()
            try:
                connection = sqlite3.connect(raw_handle.name)
                try:
                    connection.execute(
                        "INSERT INTO sum_sheets (id, name, position, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                        (str(sheet_id), "Sheet 1", 0, now, now),
                    )
                    connection.commit()
                finally:
                    connection.close()
                with open(raw_handle.name, "rb") as file_handle:
                    raw_data = file_handle.read()
            finally:
                try:
                    os.unlink(raw_handle.name)
                except OSError:
                    pass
        finally:
            try:
                os.unlink(handle.name)
            except OSError:
                pass
        return self._publish_workbook(
            user_id,
            title,
            scope,
            server_id,
            raw_data,
            0,
            template=template,
            workbook_id=workbook_id,
        )

    def create_from_template(
        self,
        user_id: int,
        template_id: int,
        title: str,
        scope: str = "personal",
        server_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Instantiate a copy of a template workbook into a new workbook.

        The template must be visible to ``user_id`` (owner, server member, or
        live grant). The copy reuses the template's materialized file bytes,
        keeps its revision (the blob already carries the cells), and starts
        with an empty operation log so edits to the copy never affect the
        template.
        """
        template = self._workbook(user_id, template_id)
        if not int(template.get("is_template") or 0):
            raise SumValidationError("Source workbook is not a template")
        title = cast(
            str,
            bound_workspace_text(
                title,
                "title",
                max_length=MAX_WORKSPACE_TITLE_LENGTH,
                required=True,
                error_cls=SumValidationError,
            ),
        )
        scope = str(scope or "personal").strip().lower()
        if scope not in ("personal", "server"):
            raise SumValidationError("scope must be personal or server")
        if scope == "server" and server_id is None:
            raise SumValidationError("server_id is required for server workbooks")
        if scope == "personal" and server_id is not None:
            raise SumValidationError("personal workbooks cannot include server_id")
        if server_id is not None and not self._is_member(user_id, int(server_id)):
            raise SumPermissionError("You are not a member of this server")
        # Materialize the template's current file bytes (operations log is
        # replayed into the snapshot, so the copy starts fully materialized).
        workbook_id = self._generate_id()
        data = self._fresh_identity_bytes(
            self._file_bytes(int(template_id)), workbook_id
        )
        revision = int(template.get("current_revision") or 0)
        return self._publish_workbook(
            user_id,
            title,
            scope,
            server_id,
            data,
            revision,
            template=False,
            workbook_id=workbook_id,
        )

    def _fresh_identity_bytes(self, data: bytes, workbook_id: int) -> bytes:
        """Reset the copied file's identity-scoped state for a new workbook.

        The workbook file's ``sum_operations`` log is the replay/dedupe
        authority for client-chosen operation ids, and its key
        (``actor_id, operation_id``) is scoped to the file it lives in.
        Template instantiation copies the template's file wholesale, so
        without this reset a nonce reused in the copy would replay the
        template's revision and silently suppress the new edit. The copy is a
        new identity: it starts with an empty log and its own id in
        ``sum_meta``.
        """
        from .container import encode_container

        connection, path = self._open_sqlite(data)
        try:
            self._reset_file_identity(connection, workbook_id)
            connection.commit()
            with open(path, "rb") as file_handle:
                raw = file_handle.read()
        finally:
            self._close_sqlite(connection, path)
        return encode_container(raw)

    def _adopt_uploaded_identity(self, data: bytes, workbook_id: int) -> bytes:
        """Re-identify a whole-file upload that came from another workbook.

        ``upload_file`` publishes an arbitrary user-supplied ``.plexisum``
        blob, and the file's ``sum_operations`` log is the replay/dedupe
        authority for client-chosen operation ids. Importing a file exported
        from a different workbook would graft that workbook's keys onto this
        one: a nonce replayed from the exported log would resolve to the
        foreign revision and silently suppress the new edit here, and the
        foreign history would surface through ``replay_operations``. Keeping
        the log is only safe when the file attests to this workbook's own
        identity in ``sum_meta`` (the backup/restore round trip) *and* every
        kept row belongs to this workbook's operation history; otherwise the
        import is a new identity and starts with an empty log, exactly like
        template instantiation.
        """
        connection, path = self._open_sqlite(data)
        try:
            rows = connection.execute(
                "SELECT value FROM sum_meta WHERE key = 'workbook_id'"
            ).fetchall()
            # A single matching row is the only unambiguous attestation. An
            # upload is arbitrary SQLite, so sum_meta need not carry its
            # primary key: duplicate rows could name several identities and a
            # first-row match would keep the foreign log.
            if len(rows) == 1 and str(rows[0]["value"]) == str(int(workbook_id)):
                # The identity row is client-supplied metadata, not proof: a
                # crafted import can claim it while carrying another
                # generation's log. Adopt rows only when this workbook
                # already knows each (actor, nonce, revision); a genuine
                # backup is a subset of its own history, while a foreign or
                # colliding row is not.
                uploaded_keys = [
                    self._operation_key(row)
                    for row in connection.execute(
                        "SELECT actor_id, operation_id, result_revision "
                        "FROM sum_operations"
                    ).fetchall()
                ]
                known = self._known_operation_keys(int(workbook_id))
                if all(key is not None and key in known for key in uploaded_keys):
                    return data
            self._reset_file_identity(connection, workbook_id)
            connection.commit()
            with open(path, "rb") as file_handle:
                return file_handle.read()
        finally:
            self._close_sqlite(connection, path)

    @staticmethod
    def _reset_file_identity(connection: sqlite3.Connection, workbook_id: int) -> None:
        """Drop the file-scoped operation keys and stamp the owning id."""
        connection.execute("DELETE FROM sum_operations")
        # Delete before inserting rather than INSERT OR REPLACE: an uploaded
        # file's sum_meta may lack the key's uniqueness, and a stale foreign
        # row left behind would make later identity checks ambiguous.
        connection.execute("DELETE FROM sum_meta WHERE key = 'workbook_id'")
        connection.execute(
            "INSERT INTO sum_meta (key, value) VALUES ('workbook_id', ?)",
            (str(int(workbook_id)),),
        )

    @staticmethod
    def _operation_key(row: Any) -> Optional[Tuple[int, str, int]]:
        """Parse an oplog row into its dedupe key, or None when malformed.

        Only the exact storage classes a genuine log row produces are
        accepted: INTEGER actor/revision and TEXT nonce. SQLite is
        dynamically typed, so a crafted import can store REAL (NaN, -0.0,
        infinity, values beyond 2^63), BLOB, NULL or JSON text in any
        column. Coercing those with ``int()``/``str()`` projects them onto
        keys this workbook may already know -- ``int(1.0) == 1``,
        ``int("1") == 1``, ``str(b"x") == "b'x'"``, ``str(None) == "None"``
        -- and the foreign row would then be adopted as this workbook's
        history. Any other storage class is malformed input, never a crash.
        """
        actor_id = row["actor_id"]
        operation_id = row["operation_id"]
        result_revision = row["result_revision"]
        if (
            type(actor_id) is not int
            or type(operation_id) is not str
            or type(result_revision) is not int
        ):
            return None
        return (actor_id, operation_id, result_revision)

    def _known_operation_keys(self, workbook_id: int) -> set[Tuple[int, str, int]]:
        """Every oplog key this workbook's current generation has produced.

        The main-database log holds operations not yet flushed into the file;
        the stored file holds every operation since its last identity reset.
        A genuine backup/restore is a subset of their union, so a row outside
        it came from another generation (or was rewritten to collide).
        """
        known: set[Tuple[int, str, int]] = set()
        for row in self._db.fetch_all(
            "SELECT actor_id, operation_id, result_revision FROM sum_operations "
            "WHERE workbook_id = ?",
            (int(workbook_id),),
        ):
            key = self._operation_key(row)
            if key is not None:
                known.add(key)
        connection, path = self._open_sqlite(self._file_bytes(int(workbook_id)))
        try:
            rows = connection.execute(
                "SELECT actor_id, operation_id, result_revision FROM sum_operations"
            ).fetchall()
        finally:
            self._close_sqlite(connection, path)
        for row in rows:
            key = self._operation_key(row)
            if key is not None:
                known.add(key)
        return known

    def _publish_workbook(
        self,
        user_id: int,
        title: str,
        scope: str,
        server_id: Optional[int],
        data: bytes,
        revision: int,
        template: bool = False,
        workbook_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Shared workbook publication: blob save + artifact + metadata row.

        Used by fresh creation and template instantiation so both paths keep
        the same transactional guarantees (artifact identity and workbook
        metadata commit together; the file is stored outside the main DB).
        """
        # As with revision publication, reject a caller-owned outer
        # transaction before creating an external blob. Otherwise that outer
        # rollback could discard the metadata while the file remains stored.
        if getattr(self._db, "transaction_depth", 0) > 0 or getattr(
            self._db, "in_transaction", False
        ):
            raise SumStorageError(
                "PlexiSum workbook creation requires a standalone transaction"
            )
        workbook_id = workbook_id if workbook_id is not None else self._generate_id()
        now = int(time.time() * 1000)
        path, size, checksum = self._save_file(workbook_id, int(revision), data)
        artifact_id = None
        transaction_started = False
        try:
            # Keep the artifact identity and workbook metadata in one main-DB
            # transaction. Workbook cells remain exclusively in the blob.
            self._db.begin_transaction()
            transaction_started = True
            from src.core.artifacts.manager import ArtifactManager
            from src.core.artifacts.models import ArtifactType

            artifact = ArtifactManager(self._db).create(
                conversation_id=None,
                author_id=user_id,
                artifact_type=ArtifactType.SUM,
                title=title,
                server_id=server_id,
                payload={"workbook_id": str(workbook_id)},
                emit_event=False,
            )
            artifact_id = validate_artifact_id(artifact.id)
            self._db.execute(
                "INSERT INTO sum_workbooks (id, artifact_id, owner_id, title, scope, server_id, current_revision, blob_revision, blob_path, file_size, checksum, is_template, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    workbook_id,
                    artifact_id,
                    user_id,
                    title,
                    scope,
                    server_id,
                    int(revision),
                    int(revision),
                    path,
                    size,
                    checksum,
                    1 if template else 0,
                    now,
                    now,
                ),
            )
            self._db.execute(
                "INSERT INTO sum_revision_blobs "
                "(id, workbook_id, revision, blob_path, checksum, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (self._generate_id(), workbook_id, int(revision), path, checksum, now),
            )
            self._audit(
                "create",
                "workbook",
                workbook_id,
                user_id,
                {
                    "title": title,
                    "scope": scope,
                    "artifact_id": artifact_id,
                    "template": bool(template),
                },
            )
            self._db.commit()
            transaction_started = False
        except Exception:
            if transaction_started or getattr(self._db, "in_transaction", False):
                try:
                    self._db.rollback()
                except Exception as rollback_error:
                    import utils.logger as logger

                    logger.debug(f"sum workbook rollback failed: {rollback_error}")
            self._blob.delete(path)
            # The rollback above normally removes the artifact too. This
            # compensation handles adapters that commit artifact writes
            # independently, without masking the original error.
            if artifact_id is not None:
                try:
                    from src.core.artifacts.repository import delete_artifact

                    delete_artifact(self._db, artifact_id)
                except Exception as artifact_error:
                    import utils.logger as logger

                    logger.debug(f"sum artifact delete failed: {artifact_error}")
            raise
        self._cache_current_file(workbook_id, int(revision), data)
        # The artifact event must follow the commit; otherwise a failed
        # transaction can announce an identity that was rolled back.
        try:
            if artifact_id is not None:
                from src.core.artifacts.manager import ArtifactManager

                committed_artifact = ArtifactManager(self._db).get(int(artifact_id))
                if committed_artifact is not None:
                    ArtifactManager(self._db)._emit_lifecycle_event(
                        "create", committed_artifact
                    )
        except Exception:
            import utils.logger as logger

            logger.debug("PlexiSum artifact create event failed", exc_info=True)
        return self.get_workbook(user_id, workbook_id)

    def set_pinned(
        self, user_id: int, workbook_id: int, pinned: bool
    ) -> Dict[str, Any]:
        """Pin (or unpin) a workbook for its owner's home surface."""
        row = self._workbook(user_id, workbook_id)
        viewer = self._viewer_permissions(user_id, int(workbook_id), workbook=row)
        if not viewer.get("can_edit"):
            raise SumPermissionError("You do not have edit access to this workbook")
        # Pinning is a home-surface preference, not content activity: it must
        # not bump updated_at (which drives the recent-workbooks ordering).
        self._db.execute(
            "UPDATE sum_workbooks SET pinned = ? WHERE id = ?",
            (1 if pinned else 0, int(workbook_id)),
        )
        # Refresh the denormalized flag carried by the verified snapshot
        # from the value just written, so the hydrated result is identical
        # to a fresh read without a second row read or authorization gate.
        projected = dict(row)
        projected["pinned"] = 1 if pinned else 0
        return self.get_workbook(user_id, workbook_id, workbook=projected)

    def set_template(
        self, user_id: int, workbook_id: int, is_template: bool
    ) -> Dict[str, Any]:
        """Mark (or unmark) a workbook as a reusable template.

        Only an editor may toggle the flag. Templates are server-flagged
        workbooks listed by ``list_workbooks(template=True)`` and instantiated
        through ``create_from_template``.
        """
        row = self._workbook(user_id, workbook_id)
        viewer = self._viewer_permissions(user_id, int(workbook_id), workbook=row)
        if not viewer.get("can_edit"):
            raise SumPermissionError("You do not have edit access to this workbook")
        now = int(time.time() * 1000)
        self._db.execute(
            "UPDATE sum_workbooks SET is_template = ?, updated_at = ? WHERE id = ?",
            (1 if is_template else 0, now, int(workbook_id)),
        )
        self._audit(
            "set_template" if is_template else "unset_template",
            "workbook",
            int(workbook_id),
            user_id,
        )
        projected = dict(row)
        projected["is_template"] = 1 if is_template else 0
        projected["updated_at"] = now
        return self.get_workbook(user_id, workbook_id, workbook=projected)

    def get_workbook(
        self,
        user_id: int,
        workbook_id: int,
        *,
        workbook: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        # ``workbook`` is an optional same-request prefetch: set_pinned /
        # set_template already resolved and authorized the FULL row via
        # ``_workbook`` before writing. Reusing that verified row here
        # avoids a second SELECT of the identical workbook row and a second
        # run of the same ``_authorize`` live gate for the same snapshot.
        # A prefetch that does not belong to ``workbook_id`` (or is
        # malformed) is discarded and the original live-gated read runs,
        # so a stale or attacker-shaped row can never widen access.
        prefetched = None
        if workbook is not None:
            try:
                row_id = (
                    workbook.get("id")
                    if isinstance(workbook, dict)
                    else getattr(workbook, "id", None)
                )
                # Only a genuine integer id from an authoritative row may
                # attest identity: int() laundering ("05" -> 5, True -> 1)
                # must not be accepted as a matching prefetch.
                if type(row_id) is int and row_id == int(workbook_id):
                    prefetched = workbook
            except (TypeError, ValueError, AttributeError):
                prefetched = None
        row = (
            prefetched
            if prefetched is not None
            else self._workbook(user_id, workbook_id)
        )
        # Read sheet metadata from the already-materialized live connection
        # rather than serializing the whole workbook into a container and
        # reopening it (and replaying additive-schema DDL) just to list sheets.
        sheets = self._read_sheets(workbook_id)
        return {
            "id": str(row["id"]),
            "artifact_id": str(row["artifact_id"])
            if row.get("artifact_id") is not None
            else None,
            "owner_id": str(row["owner_id"]),
            "title": row["title"],
            "scope": row["scope"],
            "server_id": str(row["server_id"])
            if row.get("server_id") is not None
            else None,
            "current_revision": int(row["current_revision"]),
            "sheets": sheets,
            "pinned": bool(int(row.get("pinned") or 0)),
            "is_template": bool(int(row.get("is_template") or 0)),
            "index_state": str(row.get("index_state") or "none"),
            "calculation_state": str(row.get("calculation_state") or "none"),
            "created_at": int(row["created_at"]),
            "updated_at": int(row["updated_at"]),
            "my_permissions": self._viewer_permissions(
                user_id, int(row["id"]), workbook=row
            ),
        }

    def list_workbooks(
        self,
        user_id: int,
        limit: int = 50,
        offset: int = 0,
        template: bool = False,
        search: Optional[str] = None,
        scope: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        limit = max(1, min(int(limit), 100))
        offset = max(0, int(offset))
        # In addition to owned and server-scope workbooks, include workbooks
        # shared with this user through a live grant (view or edit).
        now = int(time.time() * 1000)
        where = (
            "deleted = 0 AND is_template = ? AND (owner_id = ? OR "
            "(scope = 'server' AND server_id IN "
            "(SELECT server_id FROM srv_members WHERE user_id = ?)) OR "
            "EXISTS (SELECT 1 FROM sum_grants g "
            "WHERE g.workbook_id = sum_workbooks.id AND g.subject_id = ? "
            "AND g.revoked_at IS NULL "
            "AND (g.expires_at IS NULL OR g.expires_at > ?) "
            "AND " + GRANT_ISSUER_ACTIVE_SQL + "))"
        )
        params: list = [1 if template else 0, user_id, user_id, user_id, now]
        if scope is not None:
            normalized_scope = str(scope).strip().lower()
            if normalized_scope not in ("personal", "server"):
                raise SumValidationError("scope must be personal or server")
            where += " AND scope = ?"
            params.append(normalized_scope)
        if search:
            raw = str(search).strip()
            if raw:
                # Escape LIKE wildcards so a literal %, _ or \ in the query
                # cannot over-match (e.g. searching "%" must not list every
                # workbook). Parameterization alone does not do this.
                escaped = (
                    raw.lower()
                    .replace("\\", "\\\\")
                    .replace("%", "\\%")
                    .replace("_", "\\_")
                )
                needle = f"%{escaped}%"
                where += " AND LOWER(title) LIKE ? ESCAPE '\\'"
                params.append(needle)
        count = self._db.fetch_one(
            f"SELECT COUNT(*) AS count FROM sum_workbooks WHERE {where}", tuple(params)
        )
        # Pinned workbooks float to the top of the home surface; templates are
        # newest-first within their own listing.
        order = "pinned DESC, updated_at DESC" if not template else "updated_at DESC"
        rows = self._db.fetch_all(
            f"SELECT * FROM sum_workbooks WHERE {where} ORDER BY {order} LIMIT ? OFFSET ?",
            tuple(params) + (limit, offset),
        )
        # Resolve the page's viewer grants in one query. Using the same ``now``
        # as the visibility filter keeps the reported permissions consistent
        # with the rows that made it onto the page; the lookup is keyed to this
        # viewer and these workbook ids, so no other user's grants can leak.
        grants_by_workbook = (
            self._grant_permissions_bulk(
                [int(row["id"]) for row in rows], user_id, now=now
            )
            if rows
            else {}
        )
        items = []
        for row in rows:
            workbook_id = int(row["id"])
            items.append(
                {
                    "id": str(row["id"]),
                    "artifact_id": str(row["artifact_id"])
                    if row.get("artifact_id") is not None
                    else None,
                    "owner_id": str(row["owner_id"]),
                    "title": row["title"],
                    "scope": row["scope"],
                    "server_id": str(row["server_id"])
                    if row.get("server_id") is not None
                    else None,
                    "current_revision": int(row["current_revision"]),
                    "pinned": bool(int(row.get("pinned") or 0)),
                    "is_template": bool(int(row.get("is_template") or 0)),
                    "index_state": str(row.get("index_state") or "none"),
                    "calculation_state": str(row.get("calculation_state") or "none"),
                    "created_at": int(row["created_at"]),
                    "updated_at": int(row["updated_at"]),
                    # SECURITY: the listing must report the viewer's REAL
                    # effective access. Omitting this let the API response
                    # schema's default (can_view/can_edit = true) fabricate a
                    # full-edit grant on every listed workbook, so a view-only
                    # grantee was told they could edit.
                    "my_permissions": self._viewer_permissions(
                        user_id,
                        workbook_id,
                        workbook=row,
                        grants=grants_by_workbook.get(workbook_id, frozenset()),
                    ),
                }
            )
        return items, int(count["count"]) if count else 0

    def delete_workbook(self, user_id: int, workbook_id: int) -> None:
        workbook = self._workbook(user_id, workbook_id, mutation=True)
        self._require_workbook_owner(workbook, user_id)
        if getattr(self._db, "transaction_depth", 0) > 0 or getattr(
            self._db, "in_transaction", False
        ):
            raise SumStorageError(
                "PlexiSum lifecycle writes require a standalone transaction"
            )
        now = int(time.time() * 1000)
        artifact_id = workbook.get("artifact_id")
        if artifact_id is not None:
            artifact_id = validate_artifact_id(artifact_id)
        self._db.begin_transaction()
        try:
            self._db.execute(
                "UPDATE sum_workbooks SET deleted = 1, updated_at = ? WHERE id = ?",
                (now, int(workbook_id)),
            )
            # The artifact is the platform-owned lifecycle identity for the
            # workbook. Archive it with the metadata row so universal-app and
            # artifact queries do not expose a deleted workbook as live.
            if artifact_id is not None:
                from src.core.artifacts.manager import ArtifactManager
                from src.core.artifacts.models import ArtifactStatus

                ArtifactManager(self._db).update(
                    int(artifact_id), status=ArtifactStatus.ARCHIVED, emit_event=False
                )
            self._audit("delete", "workbook", int(workbook_id), user_id)
            # Purge only buffered operations that are already materialized in
            # the stored blob; unflushed rows must survive so a restore can
            # replay them.
            self._db.execute(
                "DELETE FROM sum_operations WHERE workbook_id = ? "
                "AND result_revision <= (SELECT blob_revision FROM "
                "sum_workbooks WHERE id = ?)",
                (int(workbook_id), int(workbook_id)),
            )
            self._db.commit()
        except Exception:
            if getattr(self._db, "in_transaction", False):
                self._db.rollback()
            raise
        # Drop any live session; its log rows are gone, so a stale in-memory
        # copy must never be reused after a restore.
        with self._session_lock(int(workbook_id)):
            self._drop_session(int(workbook_id))
        # Emit only after both workbook and artifact state are committed.
        if artifact_id is not None:
            try:
                from src.core.artifacts.manager import ArtifactManager

                committed_artifact = ArtifactManager(self._db).get(int(artifact_id))
                if committed_artifact is not None:
                    ArtifactManager(self._db)._emit_lifecycle_event(
                        "update", committed_artifact
                    )
            except Exception:
                import utils.logger as logger

                logger.debug("PlexiSum artifact archive event failed", exc_info=True)

    def restore_workbook(self, user_id: int, workbook_id: int) -> Dict[str, Any]:
        row = self._db.fetch_one(
            "SELECT * FROM sum_workbooks WHERE id = ? AND deleted = 1",
            (int(workbook_id),),
        )
        if not row:
            raise SumNotFoundError("Deleted workbook not found")
        self._authorize(row, user_id, mutation=True)
        self._require_workbook_owner(row, user_id)
        if getattr(self._db, "transaction_depth", 0) > 0 or getattr(
            self._db, "in_transaction", False
        ):
            raise SumStorageError(
                "PlexiSum lifecycle writes require a standalone transaction"
            )
        now = int(time.time() * 1000)
        artifact_id = row.get("artifact_id")
        if artifact_id is not None:
            artifact_id = validate_artifact_id(artifact_id)
        self._db.begin_transaction()
        try:
            self._db.execute(
                "UPDATE sum_workbooks SET deleted = 0, updated_at = ? WHERE id = ?",
                (now, int(workbook_id)),
            )
            if artifact_id is not None:
                from src.core.artifacts.manager import ArtifactManager
                from src.core.artifacts.models import ArtifactStatus

                ArtifactManager(self._db).update(
                    int(artifact_id), status=ArtifactStatus.COMPLETED, emit_event=False
                )
            self._audit("restore", "workbook", int(workbook_id), user_id)
            self._db.commit()
        except Exception:
            if getattr(self._db, "in_transaction", False):
                self._db.rollback()
            raise
        with self._session_lock(int(workbook_id)):
            self._drop_session(int(workbook_id))
        # Emit only after both workbook and artifact state are committed.
        if artifact_id is not None:
            try:
                from src.core.artifacts.manager import ArtifactManager

                committed_artifact = ArtifactManager(self._db).get(int(artifact_id))
                if committed_artifact is not None:
                    ArtifactManager(self._db)._emit_lifecycle_event(
                        "update", committed_artifact
                    )
            except Exception:
                import utils.logger as logger

                logger.debug("PlexiSum artifact restore event failed", exc_info=True)
        # The row fetched for authorization (deleted = 1) is the exact
        # same row get_workbook() would read after this restore. Reuse it
        # so hydration does not issue a second SELECT or re-run the same
        # live gate. The write flipped ``deleted`` back to 0 and bumped
        # ``updated_at``; project those from the values just written while
        # every other field get_workbook() reads is unchanged.
        # get_workbook() accepts this prefetch only on a genuine integer
        # id matching workbook_id, so a stale, foreign or laundered row
        # ("05", True) still falls back to the live-gated read.
        projected = dict(row)
        projected["deleted"] = 0
        projected["updated_at"] = now
        return self.get_workbook(user_id, workbook_id, workbook=projected)

    # ── file download / upload ───────────────────────────────────────────────

    def download_file(self, user_id: int, workbook_id: int) -> Dict[str, Any]:
        """Return the current workbook file for authorized download.

        The payload is the RAW SQLite bytes (base64-encoded), not the PXSM
        storage container: ``upload_file`` accepts both forms, and the
        download/upload round-trip must hand back a file that opens directly
        as a SQLite database (the previous double-wrapped container could
        not).
        """
        row = self._workbook(user_id, workbook_id)
        raw_data = self._file_bytes(workbook_id)
        if raw_data[:4] == b"PXSM":
            from .container import decode_container

            db_bytes, _, _ = decode_container(raw_data)
        else:
            db_bytes = raw_data
        self._audit(
            "download",
            "workbook_file",
            int(workbook_id),
            user_id,
            {"size": len(db_bytes)},
        )
        return {
            "workbook_id": str(workbook_id),
            "filename": f"{row['title'] or 'workbook'}.plexisum",
            "content": base64.b64encode(db_bytes).decode("ascii"),
            "size": len(db_bytes),
        }

    def _check_replacement_range_permissions(
        self,
        workbook: Dict[str, Any],
        user_id: int,
        current_bytes: bytes,
        replacement_bytes: bytes,
    ) -> None:
        """Fail closed when a whole-file write would rewrite protected cells.

        ``upload_file`` and ``restore_snapshot`` publish an arbitrary workbook
        blob instead of going through ``apply_operation``. Range permissions
        live in the main database, not in that blob, so without this check an
        ``edit`` grantee could download the file, edit a cell inside an
        owner-created ``read_only`` range, and upload the forgery back. Only
        changed coordinates are compared: an untouched protected cell or a
        legitimate upload that edits elsewhere stays allowed.
        """
        # Use the authoritative row already fetched for authorization. Do not
        # re-read sum_workbooks here, and do not coerce a malformed-but-int-like
        # owner_id into ownership (type() also rejects bool).
        owner_id = workbook["owner_id"]
        if type(owner_id) is int and owner_id == int(user_id):
            return
        read_only = self._db.fetch_all(
            "SELECT sheet_id, row_start, row_end, column_start, column_end "
            "FROM sum_range_permissions WHERE workbook_id = ? AND permission = 'read_only'",
            (int(workbook["id"]),),
        )
        if not read_only:
            return
        bands: Dict[str, List[Tuple[int, int, int, int]]] = {}
        for band in read_only:
            bands.setdefault(str(band["sheet_id"]), []).append(
                (
                    int(band["row_start"]),
                    int(band["row_end"]),
                    int(band["column_start"]),
                    int(band["column_end"]),
                )
            )

        current_connection: Optional[sqlite3.Connection] = None
        replacement_connection: Optional[sqlite3.Connection] = None
        current_path = ""
        replacement_path = ""
        try:
            current_connection, current_path = self._open_sqlite(current_bytes)
            replacement_connection, replacement_path = self._open_sqlite(
                replacement_bytes
            )
            current_conn = current_connection
            replacement_conn = replacement_connection
            if current_conn is None or replacement_conn is None:
                raise SumStorageError("Workbook file could not be compared")
            # Range permissions are keyed by sheet_id in the main database. A
            # non-owner must not sidestep them by remapping/renaming sheets in
            # the replacement file.
            current_sheets = {
                str(row["id"])
                for row in current_conn.execute("SELECT id FROM sum_sheets").fetchall()
            }
            replacement_sheets = {
                str(row["id"])
                for row in replacement_conn.execute(
                    "SELECT id FROM sum_sheets"
                ).fetchall()
            }
            if current_sheets != replacement_sheets:
                raise SumPermissionError(
                    "Cannot change workbook sheets through a file replacement"
                )

            def protected_cells(
                connection: sqlite3.Connection,
            ) -> Dict[Tuple[str, int, int], Tuple[Any, Any, Any, Any]]:
                # The viewport renders a merged view: sum_cells rows plus
                # sum_column_segments cells that fill gaps where no sparse row
                # exists. Compare that same merged view, not just sum_cells;
                # otherwise a forged blob can leave sum_cells untouched and
                # inject a segment at an EMPTY protected coordinate. before
                # and after would both lack the coordinate, so the check would
                # miss an added cell that the session-path viewport renders
                # inside a read_only band.
                cells: Dict[Tuple[str, int, int], Tuple[Any, Any, Any, Any]] = {}
                # Segment cells go in first; sparse sum_cells rows are layered
                # on top so they win at coordinates present in both -- exactly
                # the viewport's "sparse cells take precedence" merge rule.
                # Legitimate promotion adds shadowed segment rows without
                # changing the effective (sparse) value, so those still compare
                # equal; only a segment at an otherwise empty coordinate is an
                # addition. A missing/unreadable segment table (older blobs)
                # simply contributes no segment cells, as in the viewport.
                try:
                    segment_rows = connection.execute(
                        "SELECT sheet_id, column_id, compressed_values "
                        "FROM sum_column_segments"
                    ).fetchall()
                except sqlite3.Error:
                    segment_rows = []
                for segment_row in segment_rows:
                    sheet_id = str(segment_row["sheet_id"])
                    sheet_bands = bands.get(sheet_id)
                    if not sheet_bands:
                        continue
                    try:
                        column_index = int(segment_row["column_id"])
                    except (TypeError, ValueError):
                        continue
                    try:
                        decoded = SegmentEncoder.decode_segment(
                            segment_row["compressed_values"]
                        )
                    except Exception:
                        # The viewport skips undecodable segments; so do we.
                        continue
                    for cell in decoded.get("cells", []) or []:
                        if not isinstance(cell, dict):
                            continue
                        try:
                            row_index = int(cell.get("row_index", cell.get("row", 0)))
                        except (TypeError, ValueError):
                            continue
                        if not any(
                            row_start <= row_index < row_end
                            and column_start <= column_index < column_end
                            for row_start, row_end, column_start, column_end in sheet_bands
                        ):
                            continue
                        cells[(sheet_id, row_index, column_index)] = (
                            cell.get("value_type", "blank"),
                            cell.get("value_json"),
                            cell.get("formula"),
                            cell.get("style_json"),
                        )
                for row in connection.execute(
                    "SELECT sheet_id, row_index, column_index, value_type, "
                    "value_json, formula, style_json FROM sum_cells"
                ):
                    sheet_id = str(row["sheet_id"])
                    sheet_bands = bands.get(sheet_id)
                    if not sheet_bands:
                        continue
                    row_index = int(row["row_index"])
                    column_index = int(row["column_index"])
                    if not any(
                        row_start <= row_index < row_end
                        and column_start <= column_index < column_end
                        for row_start, row_end, column_start, column_end in sheet_bands
                    ):
                        continue
                    cells[(sheet_id, row_index, column_index)] = (
                        row["value_type"],
                        row["value_json"],
                        row["formula"],
                        row["style_json"],
                    )
                return cells

            before = protected_cells(current_conn)
            after = protected_cells(replacement_conn)
        except sqlite3.Error as exc:
            raise SumValidationError("Workbook file could not be compared") from exc
        finally:
            if replacement_connection is not None:
                self._close_sqlite(replacement_connection, replacement_path)
            if current_connection is not None:
                self._close_sqlite(current_connection, current_path)

        # A changed, added, or removed protected cell is a write to that range.
        if before != after:
            raise SumPermissionError("Cannot change cells inside a protected range")

    def upload_file(
        self,
        user_id: int,
        workbook_id: int,
        data: bytes,
        base_revision: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Replace the workbook file after validating it is a .plexisum file."""
        workbook = self._workbook(user_id, workbook_id, mutation=True)
        data = bound_workspace_payload(
            data,
            max_bytes=MAX_WORKSPACE_PAYLOAD_BYTES,
            error_cls=SumValidationError,
        )
        self._validate_workbook_file(data)
        if data[:4] == b"PXSM":
            from .container import decode_container

            db_bytes, _, _ = decode_container(data)
        else:
            db_bytes = data
        # The uploaded file brings its own operation log. Keep it only when it
        # attests to this workbook's identity; an import of another workbook's
        # file must not inherit its client nonces.
        db_bytes = self._adopt_uploaded_identity(db_bytes, int(workbook_id))
        # A whole-file upload replaces every cell at once, so it cannot rely on
        # the per-cell apply_operation gate. Compare it with the materialized
        # file first and refuse any non-owner rewrite of a protected cell.
        self._check_replacement_range_permissions(
            workbook, user_id, self._file_bytes(int(workbook_id)), db_bytes
        )
        # Reuse the row fetched for authorization; the promotion below is the
        # only writer and performs its own compare-and-swap on the revision.
        base = workbook["current_revision"]
        if base_revision is not None and int(base_revision) != int(base):
            raise SumConflictError(f"Workbook revision is {base}")
        revision = int(base) + 1
        now = int(time.time() * 1000)
        path, size, checksum = self._publish_revision(
            int(workbook_id),
            int(base),
            int(revision),
            db_bytes,
            now,
            "Workbook revision changed during upload",
        )
        self._audit(
            "upload",
            "workbook_file",
            int(workbook_id),
            user_id,
            {"revision": revision, "size": size, "checksum": checksum[:16]},
        )
        try:
            # Identity/scope/owner are unchanged by a blob promotion, so the
            # row fetched for authorization is sufficient for the update event.
            self._emit_update(workbook, revision, user_id)
        except Exception:
            import utils.logger as logger

            logger.debug("PlexiSum update emit failed", exc_info=True)
        return {
            "workbook_id": str(workbook_id),
            "revision": revision,
            "size": size,
            "checksum": checksum,
        }

    def _validate_workbook_file(self, data: bytes) -> None:
        """Validate format, integrity, and resource bounds before storage."""
        from .container import decode_container

        max_bytes = 50 * 1024 * 1024
        if not isinstance(data, bytes) or not data:
            raise SumValidationError("Workbook file is required")
        if len(data) > max_bytes:
            raise SumValidationError("Workbook file is too large")
        if data[:4] == b"PXSM":
            try:
                db_bytes, _, _ = decode_container(data)
            except (ValueError, RuntimeError) as exc:
                raise SumValidationError(
                    "File is not a valid PlexiSum container"
                ) from exc
            if len(db_bytes) > max_bytes:
                raise SumValidationError("Workbook file is too large")
            if not db_bytes.startswith(b"SQLite format 3"):
                raise SumValidationError(
                    "Container does not contain a valid SQLite database"
                )
            data = db_bytes
        elif not data.startswith(b"SQLite format 3"):
            raise SumValidationError(
                "File is not a PlexiSum container or SQLite database"
            )
        try:
            connection, path = self._open_sqlite(data)
        except SumStorageError as exc:
            raise SumValidationError(
                "File is not a supported PlexiSum workbook"
            ) from exc
        try:
            format_row = connection.execute(
                "SELECT value FROM sum_meta WHERE key = 'format_version'"
            ).fetchone()
            if format_row is None or format_row["value"] != PLEXISUM_FORMAT_VERSION:
                raise SumValidationError("File is not a supported PlexiSum workbook")
            page_size = int(connection.execute("PRAGMA page_size").fetchone()[0])
            page_count = int(connection.execute("PRAGMA page_count").fetchone()[0])
            if page_size <= 0 or page_count <= 0 or page_size * page_count > max_bytes:
                raise SumValidationError("Workbook SQLite allocation is too large")
            integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
            if str(integrity).lower() != "ok":
                raise SumValidationError("Workbook SQLite integrity check failed")
            object_count = int(
                connection.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('table', 'index', 'trigger', 'view')"
                ).fetchone()[0]
            )
            if object_count > 1_000:
                raise SumValidationError("Workbook contains too many SQLite objects")
            sheet_count = int(
                connection.execute(
                    "SELECT COUNT(*) FROM sum_sheets WHERE deleted = 0"
                ).fetchone()[0]
            )
            cell_count = int(
                connection.execute("SELECT COUNT(*) FROM sum_cells").fetchone()[0]
            )
            if sheet_count > 1_000 or cell_count > 5_000_000:
                raise SumValidationError("Workbook dimensions exceed supported limits")
            extent = connection.execute(
                "SELECT MAX(row_index), MAX(column_index) FROM sum_cells"
            ).fetchone()
            if extent[0] is not None and int(extent[0]) > 10_000_000:
                raise SumValidationError("Workbook row extent exceeds supported limits")
            if extent[1] is not None and int(extent[1]) > 16_384:
                raise SumValidationError(
                    "Workbook column extent exceeds supported limits"
                )
        except SumValidationError:
            raise
        except (sqlite3.Error, ValueError, TypeError) as exc:
            raise SumValidationError("File is not a valid PlexiSum workbook") from exc
        finally:
            self._close_sqlite(connection, path)

    # ── viewport reads ───────────────────────────────────────────────────────

    # ── viewport reads ───────────────────────────────────────────────────────

    # ── solo-mode helpers ─────────────────────────────────────────────────

    def _is_solo(self, workbook_id: int) -> bool:
        """Check if anyone else is subscribed to this workbook."""
        try:
            from src.api.websocket.sum import get_sum_subscription_registry

            registry = get_sum_subscription_registry()
            subscribers = registry.get_subscribers(int(workbook_id))
            return len(subscribers) <= 1
        except Exception:
            # Fail closed. This helper only selects the solo read fast-path;
            # if the subscription state cannot be read we must not assume the
            # workbook is solo. Routing through the live session instead
            # preserves correctness in every unknown-state case.
            return False
