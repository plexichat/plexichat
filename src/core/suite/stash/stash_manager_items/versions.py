import time
from typing import Any, Dict, List, Optional

from .._shared import (
    StashNotFoundError,
    StashPermissionError,
)
from ..stash_manager_protocol import StashManagerProtocol


class ItemVersionMixin(StashManagerProtocol):
    """Item version creation and reads."""

    def create_version(
        self, user_id: int, item_id: int, **fields: Any
    ) -> Dict[str, Any]:
        row = self._db.fetch_one(
            "SELECT * FROM stash_items WHERE id = ? AND deleted = 0", (int(item_id),)
        )
        if not row:
            raise StashNotFoundError("Stash item not found")
        self._authorize(row, user_id, "manage_versions", mutation=True)
        media_object_id = fields.get("media_object_id")
        self._resolve_media_object(media_object_id, user_id)
        version_id = self._generate_id()
        now = int(time.time() * 1000)
        # SEC-168: the authorization above is a snapshot of one SELECT. The
        # item can be soft-deleted, reassigned, or otherwise mutated by a
        # concurrent worker between that read and this write. Recompute the
        # ownership/status predicate inside the UPDATE (compare-and-swap)
        # and fail closed on a zero or untrustworthy rowcount, so a stale
        # caller cannot mutate the item and no orphan version is inserted.
        cursor = self._db.execute(
            "UPDATE stash_items SET current_version_id = ?, "
            "media_object_id = COALESCE(?, media_object_id), updated_at = ? "
            "WHERE id = ? AND deleted = 0 AND owner_id = ? AND updated_at = ?",
            (
                version_id,
                media_object_id,
                now,
                int(item_id),
                row["owner_id"],
                row["updated_at"],
            ),
        )
        changed = getattr(cursor, "rowcount", None)
        if (
            not isinstance(changed, int)
            or isinstance(changed, bool)
            or changed != 1
        ):
            # No row matched (item deleted/reassigned/changed meanwhile) or
            # the driver did not report a trustworthy rowcount: deny before
            # inserting any version row.
            raise StashPermissionError(
                "Stash item changed during version creation"
            )
        self._db.execute(
            "INSERT INTO stash_versions (id, item_id, created_by, media_object_id, content_type, size_bytes, checksum, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                version_id,
                item_id,
                user_id,
                media_object_id,
                fields.get("content_type"),
                fields.get("size_bytes"),
                fields.get("checksum"),
                now,
            ),
        )
        self._audit("edit", "version", version_id, user_id, {"item_id": int(item_id)})
        if media_object_id is not None:
            self._index_item_text(int(item_id), media_object_id)
        # ``item`` is a same-request prefetch: create_version already resolved
        # and authorized this FULL row via ``_authorize`` before writing.
        # Reusing it in get_version avoids a second SELECT of the identical
        # stash_items row and a second run of the same live gate. The write
        # changed current_version_id, media_object_id and updated_at, so
        # project those from the values just written; every other field
        # get_version reads (identity, scope, owner, grants) is untouched.
        # get_version discards this prefetch unless it carries a genuine
        # integer id matching item_id, so a stale/attacker-shaped row still
        # falls back to the live-gated read.
        projected = dict(row)
        projected["current_version_id"] = version_id
        if media_object_id is not None:
            projected["media_object_id"] = media_object_id
        projected["updated_at"] = now
        return self.get_version(user_id, item_id, version_id, item=projected)

    def list_versions(
        self, user_id: int, item_id: int, limit: int = 50
    ) -> List[Dict[str, Any]]:
        item = self._db.fetch_one(
            "SELECT * FROM stash_items WHERE id = ? AND deleted = 0", (int(item_id),)
        )
        if not item:
            raise StashNotFoundError("Stash item not found")
        self._authorize(item, user_id, "view_metadata")
        rows = self._db.fetch_all(
            "SELECT * FROM stash_versions WHERE item_id = ? ORDER BY created_at DESC LIMIT ?",
            (item_id, max(1, min(int(limit), 100))),
        )
        include_storage = self._can_expose_storage(item, user_id)
        return [
            self._version_dict(row, include_storage=include_storage) for row in rows
        ]

    def get_version(
        self,
        user_id: int,
        item_id: int,
        version_id: int,
        *,
        item: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Get a version's projection.

        ``item`` is the stash_items row the caller already loaded and
        authorized against. Reusing it removes a second point read of the same
        row on mutation-then-read paths (e.g. ``create_version``). Callers
        without a row keep the authoritative lookup, so behavior is unchanged
        for direct readers.
        """
        # ``item`` is an optional same-request prefetch: create_version has
        # already resolved and authorized the FULL row before writing.
        # Reusing it here avoids a second SELECT of the identical row and a
        # second run of the same live ``_authorize`` gate. A prefetch that
        # does not belong to ``item_id`` (or is malformed) is discarded and
        # the original live-gated read runs, so a stale or attacker-shaped
        # row can never widen access.
        prefetched = None
        if item is not None:
            try:
                row_id = (
                    item.get("id")
                    if isinstance(item, dict)
                    else getattr(item, "id", None)
                )
                # Only a genuine integer id from an authoritative row may
                # attest identity: int() laundering ("05" -> 5, True -> 1)
                # must not be accepted as a matching prefetch.
                if type(row_id) is int and row_id == int(item_id):
                    prefetched = item
            except (TypeError, ValueError, AttributeError):
                prefetched = None
        if prefetched is not None:
            resolved = prefetched
        else:
            resolved = self._db.fetch_one(
                "SELECT * FROM stash_items WHERE id = ? AND deleted = 0",
                (int(item_id),),
            )
            if not resolved:
                raise StashNotFoundError("Stash item not found")
            self._authorize(resolved, user_id, "view_metadata")
        row = self._db.fetch_one(
            "SELECT * FROM stash_versions WHERE id = ? AND item_id = ?",
            (int(version_id), int(item_id)),
        )
        if not row:
            raise StashNotFoundError("Stash version not found")
        return self._version_dict(
            row, include_storage=self._can_expose_storage(resolved, user_id)
        )

    @staticmethod
    def _version_dict(
        row: Dict[str, Any], *, include_storage: bool = False
    ) -> Dict[str, Any]:
        return {
            "id": str(row["id"]),
            "item_id": str(row["item_id"]),
            "created_by": str(row["created_by"]),
            "media_object_id": row.get("media_object_id") if include_storage else None,
            "content_type": row.get("content_type") if include_storage else None,
            "size_bytes": row.get("size_bytes") if include_storage else None,
            "checksum": row.get("checksum") if include_storage else None,
            "created_at": int(row["created_at"]),
        }
