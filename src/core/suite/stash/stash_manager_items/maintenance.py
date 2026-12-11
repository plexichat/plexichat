import time
from typing import Any, Dict, List, Optional, Tuple

from .._shared import (
    StashStorageError,
)
from ..stash_manager_protocol import StashManagerProtocol


# Bound the ``media_object_id IN (...)`` of the bulk reference-count queries
# below. A retention pass can touch many media objects at once; chunking keeps
# every statement under the classic SQLite/PostgreSQL bind-variable cap.
_REF_COUNT_CHUNK = 500

# A purge claim (``deleted = 2``) whose worker died mid-purge becomes
# reclaimable again after this lease instead of stranding the row forever.
# Live claims carry a fresh ``updated_at``, so they are never reclaimable
# while their worker is still inside its media/child cleanup.
_PURGE_CLAIM_LEASE_MS = 60 * 60 * 1000


def _update_won(cursor: Any) -> bool:
    """True only when a guarded UPDATE/DELETE provably affected a row.

    Fail closed on an unreportable rowcount (``None``/missing, or a ``bool``
    masquerading as an int): an unknown count is not proof this worker won
    the claim, so the caller must neither count the row nor touch its media.
    """
    rowcount = getattr(cursor, "rowcount", None)
    return (
        isinstance(rowcount, int) and not isinstance(rowcount, bool) and rowcount >= 1
    )


def _strict_int(value: Any) -> Optional[int]:
    """Return *value* as an int only when it is an unambiguous integer.

    ``bool`` is rejected (it is an ``int`` subclass) and coercion errors are
    surfaced as ``None`` so callers can fall back to the exact per-item probe
    rather than binding a laundered value to a different media id.
    """
    if isinstance(value, (bool, float)):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _per_item_media_ref_counts(
    db: Any, media_object_id: Any, item_id: int
) -> Tuple[int, int]:
    """Exact, fail-closed per-(item, media) reference counts (legacy path)."""
    refs = db.fetch_one(
        "SELECT COUNT(*) AS count FROM stash_items "
        "WHERE deleted = 0 AND media_object_id = ? AND id <> ?",
        (media_object_id, item_id),
    )
    version_refs = db.fetch_one(
        "SELECT COUNT(*) AS count FROM stash_versions v "
        "JOIN stash_items i ON i.id = v.item_id "
        "WHERE i.deleted = 0 AND v.media_object_id = ? AND v.item_id <> ?",
        (media_object_id, item_id),
    )
    item_count = int(refs["count"]) if refs else 0
    version_count = int(version_refs["count"]) if version_refs else 0
    return item_count, version_count


def batch_media_reference_counts(
    db: Any, media_object_ids: List[Any]
) -> Dict[str, Tuple[int, int]]:
    """Return ``{media_object_id: (item_refs, version_refs)}`` in one pass.

    ``purge_deleted_items`` used to issue two ``COUNT(*)`` statements for every
    media object every soft-deleted item referenced -- 2N near-identical scans
    of ``stash_items`` / ``stash_versions`` on a large retention backlog. This
    resolves every distinct media id with one bounded ``IN`` query per reference
    table, keyed by the id actually counted.

    Security: the ``media_object_id IN (...)`` set is built exclusively from
    the refs the caller already decided to check, so an id the caller did not
    ask for can never influence the result. Values pass a strict-int gate (a
    bool or a non-integer value is skipped, exactly as the per-row binder could
    not match such a value) -- numeric ids are the only ones worth batching;
    opaque/filename refs fall back to the exact per-item probe. The map key is
    the exact string bound to the column (the column is TEXT), so no media id
    can pick up another id's verdict through int laundering. The ``deleted = 0``
    filter already excludes every item in the purge batch, which is what the
    old ``id <> item_id`` exclusion achieved.

    Fail closed: any backend or data anomaly returns an empty map so the caller
    falls back to the exact per-item probe (including its "a live reference
    keeps the object" verdict). A missing key -- e.g. a value the strict gate
    skipped -- likewise takes that legacy path. The map is never a synthesized
    grant to delete media.
    """
    keyed: List[str] = []
    seen = set()
    for value in media_object_ids:
        if _strict_int(value) is None:
            continue
        key = str(value)
        if key in seen:
            continue
        seen.add(key)
        keyed.append(key)
    if not keyed:
        return {}

    counts: Dict[str, Tuple[int, int]] = {}
    for start in range(0, len(keyed), _REF_COUNT_CHUNK):
        chunk = keyed[start : start + _REF_COUNT_CHUNK]
        binds = tuple(chunk)
        placeholders = ",".join("?" for _ in binds)
        try:
            item_rows = (
                db.fetch_all(
                    "SELECT media_object_id, COUNT(*) AS n FROM stash_items "
                    f"WHERE deleted = 0 AND media_object_id IN ({placeholders}) "
                    "GROUP BY media_object_id",
                    binds,
                )
                or []
            )
            version_rows = (
                db.fetch_all(
                    "SELECT v.media_object_id AS media_object_id, COUNT(*) AS n "
                    "FROM stash_versions v JOIN stash_items i ON i.id = v.item_id "
                    f"WHERE i.deleted = 0 AND v.media_object_id IN ({placeholders}) "
                    "GROUP BY v.media_object_id",
                    binds,
                )
                or []
            )
        except Exception:
            return {}

        chunk_keys = set(chunk)
        item_counts: Dict[str, int] = {}
        version_counts: Dict[str, int] = {}
        for target, rows in ((item_counts, item_rows), (version_counts, version_rows)):
            for row in rows:
                raw = row.get("media_object_id") if isinstance(row, dict) else None
                if raw is None:
                    continue
                key = str(raw)
                if key not in chunk_keys:
                    continue
                try:
                    target[key] = int(row["n"])
                except (KeyError, TypeError, ValueError):
                    continue
        for key in chunk:
            counts[key] = (item_counts.get(key, 0), version_counts.get(key, 0))
    return counts


class ItemMaintenanceMixin(StashManagerProtocol):
    """Ticket cleanup and deleted-item purging."""

    def cleanup_expired_tickets(self) -> int:
        """Remove redeemed and expired ticket rows without touching audit history."""
        now = int(time.time() * 1000)
        cursor = self._db.execute(
            "DELETE FROM stash_download_tickets WHERE expires_at <= ? OR redeemed_at IS NOT NULL",
            (now,),
        )
        try:
            return max(0, int(getattr(cursor, "rowcount", 0)))
        finally:
            cursor.close()

    def purge_deleted_items(self, retention_days: int = 30) -> int:
        """Hard-delete stash items soft-deleted longer than ``retention_days`` ago.

        Child rows (versions, grants, tickets) are removed first for
        databases with foreign keys enabled. Referenced media is permanently
        deleted only when it is still owned by the item owner and no other
        active Stash item references it. Compliance audit rows are retained.
        Items within the retention window remain restorable by their owner or
        server manager.

        Due rows are first claimed with a conditional UPDATE
        (``deleted = 1`` -> ``2``) so a sibling worker's restore, or a
        sibling purge's claim, between the due SELECT and the media deletes
        below wins the row outright and this pass never touches its blobs.
        """
        try:
            retention_days = max(1, int(retention_days))
        except (TypeError, ValueError):
            retention_days = 30
        now_ms = int(time.time() * 1000)
        cutoff = now_ms - retention_days * 24 * 60 * 60 * 1000
        reclaim_cutoff = now_ms - _PURGE_CLAIM_LEASE_MS
        ids = [
            row["id"]
            for row in self._db.fetch_all(
                "SELECT id, updated_at FROM stash_items "
                "WHERE (deleted = 1 AND updated_at <= ?) "
                "OR (deleted = 2 AND updated_at <= ?)",
                (cutoff, reclaim_cutoff),
            )
        ]
        purged_count = 0
        # N+1 fix: gather every media reference across the whole purge batch,
        # then resolve all of them in one bounded IN pass per reference table,
        # keyed by the strict-int id actually counted. The exact per-item probe
        # stays as a fallback for malformed ids / backend anomalies, so a live
        # reference can never be mistaken for an unreferenced object.
        work: List[Tuple[Any, Any, set]] = []
        all_media_ids: List[Any] = []
        for item_id in ids:
            item = self._db.fetch_one(
                "SELECT owner_id, media_object_id, deleted, updated_at "
                "FROM stash_items WHERE id = ?",
                (item_id,),
            )
            media_refs = set()
            if item:
                media_refs = {
                    str(item["media_object_id"])
                    for row in [item]
                    if row.get("media_object_id")
                }
                version_rows = self._db.fetch_all(
                    "SELECT media_object_id FROM stash_versions WHERE item_id = ?",
                    (item_id,),
                )
                media_refs.update(
                    str(row["media_object_id"])
                    for row in version_rows
                    if row.get("media_object_id")
                )
                all_media_ids.extend(media_refs)
            work.append((item_id, item, media_refs))

        # MULTI-NODE / sibling-refresh guard: the due SELECT above is only a
        # hint. Every worker runs this sweep against the same shared table,
        # and a sibling can RESTORE an item (``deleted = 0``,
        # ``updated_at = now``) after our snapshot but before we permanently
        # delete its media. Claim each due row with one conditional UPDATE
        # (``deleted = 1`` past retention, or a stale ``deleted = 2`` claim
        # past its lease, -> ``deleted = 2`` stamped with ``claim_now``)
        # BEFORE touching any media: exactly one winner per row proceeds,
        # and a row a sibling restored or already claimed affects zero rows
        # here, so neither its blob nor its children are touched. The
        # companion guard in ``restore_item`` (its UPDATE also requires
        # ``deleted = 1``) makes claim-vs-restore a single-winner CAS.
        claim_now = int(time.time() * 1000)
        claimed_ids = set()
        for item_id, item, _media_refs in work:
            if item is None:
                continue
            cursor = self._db.execute(
                "UPDATE stash_items SET deleted = 2, updated_at = ? "
                "WHERE id = ? AND ((deleted = 1 AND updated_at <= ?) "
                "OR (deleted = 2 AND updated_at <= ?))",
                (claim_now, item_id, cutoff, reclaim_cutoff),
            )
            if _update_won(cursor):
                claimed_ids.add(item_id)

        # Reference counts are resolved AFTER claiming: claimed rows are
        # ``deleted = 2`` (excluded from the live-reference counts exactly
        # like ``deleted = 1``), and no sibling can restore a claimed row
        # underneath the counts, so the verdict stays stable until the
        # media deletes below.
        ref_counts = batch_media_reference_counts(self._db, all_media_ids)

        for item_id, item, media_refs in work:
            if item_id not in claimed_ids:
                continue
            if item:
                cleanup_failed = bool(media_refs) and self._media is None
                for media_object_id in media_refs:
                    if self._media is None:
                        break
                    key = str(media_object_id)
                    if _strict_int(media_object_id) is not None and key in ref_counts:
                        refs_count, version_refs_count = ref_counts[key]
                    else:
                        refs_count, version_refs_count = _per_item_media_ref_counts(
                            self._db, media_object_id, item_id
                        )
                    if refs_count > 0 or version_refs_count > 0:
                        continue
                    try:
                        media_file: Optional[Any] = None
                        # Normal resolution intentionally hides soft-deleted
                        # media. Retention cleanup uses the media boundary's
                        # internal purge lookup so a previously soft-deleted
                        # file does not remain orphaned forever.
                        if str(media_object_id).isdigit():
                            purge_lookup = getattr(
                                self._media, "get_file_for_permanent_delete", None
                            )
                            if callable(purge_lookup):
                                media_file = purge_lookup(int(media_object_id))
                        if media_file is None:
                            purge_lookup_by_name = getattr(
                                self._media,
                                "get_file_by_filename_for_permanent_delete",
                                None,
                            )
                            if callable(purge_lookup_by_name):
                                media_file = purge_lookup_by_name(str(media_object_id))
                        if media_file is None:
                            media_file = self._resolve_media_object(
                                media_object_id, int(item["owner_id"])
                            )
                        if media_file is None:
                            raise StashStorageError(
                                "Referenced media object could not be resolved for purge"
                            )
                        if media_file is not None:
                            can_delete = getattr(
                                self._media, "can_delete_file_permanently", None
                            )
                            if not callable(can_delete) or not can_delete(
                                int(media_file.id)
                            ):
                                raise StashStorageError(
                                    "Media object is still referenced outside PlexiStash"
                                )
                            self._media.delete_file_permanently(
                                int(item["owner_id"]), int(media_file.id)
                            )
                    except Exception as exc:
                        import utils.logger as logger

                        logger.warning(
                            "Stash media cleanup deferred for item %s: %s",
                            item_id,
                            exc,
                        )
                        cleanup_failed = True
                if cleanup_failed:
                    # Keep metadata for a later retention pass; deleting it
                    # now would make an undeletable object untraceable.
                    # Release the claim (guarded on still holding it) back
                    # to a plain soft-deleted row stamped with the snapshot
                    # ``updated_at``, so the next pass re-selects it.
                    release_ts = _strict_int(item.get("updated_at"))
                    self._db.execute(
                        "UPDATE stash_items SET deleted = 1, updated_at = ? "
                        "WHERE id = ? AND deleted = 2 AND updated_at = ?",
                        (
                            release_ts if release_ts is not None else cutoff,
                            item_id,
                            claim_now,
                        ),
                    )
                    continue
            for query in (
                "DELETE FROM stash_download_tickets WHERE item_id = ?",
                "DELETE FROM stash_grants WHERE item_id = ?",
                "DELETE FROM stash_versions WHERE item_id = ?",
            ):
                try:
                    self._db.execute(query, (item_id,))
                except Exception as exc:
                    import utils.logger as logger

                    logger.debug("Stash purge child cleanup skipped: %s", exc)
            # Deliberately retain suite_audit_log for compliance and forensic
            # history; content retention must not erase the security trail.
            # The delete restates claim ownership: only the worker whose
            # claim stamp is still on the row may remove (and count) it.
            cursor = self._db.execute(
                "DELETE FROM stash_items "
                "WHERE id = ? AND deleted = 2 AND updated_at = ?",
                (item_id, claim_now),
            )
            if _update_won(cursor):
                purged_count += 1
        return purged_count
