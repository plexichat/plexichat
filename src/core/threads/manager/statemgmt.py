from typing import List, Optional

import utils.logger as logger
from ..models import Thread, ThreadState, AutoArchiveDuration
from ..exceptions import (
    ThreadNotFoundError,
    PermissionDeniedError,
)

from .helpers import _get_thread_internal
from .protocol import ThreadProtocol


# Bound the IN (...) lists of the channel-delete cascade. Threads per channel
# are not capped, and SQLite builds bind as few as 999 variables per
# statement, so one unbounded cascade DELETE would fail wholesale on a
# long-lived channel -- after the channel row was already tombstoned. 500
# matches the sibling bulk helpers.
_CASCADE_CHUNK = 500


# Write-time re-assertion of the authority predicate that authorizes thread
# management. ``can_manage_thread`` decides from a single read snapshot that
# the actor is either the thread's owner or holds a server-scoped
# ``threads.manage`` grant (an administrator/wildcard grant counts too). The
# state-changing UPDATE below is a separate, autocommitted statement whose
# WHERE only re-checks ``state``; without this guard an ownership transfer or
# role revocation landing between the gate and the write lets a stale,
# previously-authorized actor archive the thread. The predicate below
# recomputes ownership from the row being written and the role grants from the
# authoritative server/member/role tables *as the write executes*. Fixed SQL
# text; every external value stays a bound parameter.
_THREAD_AUTHORITY_GUARD_SQL = (
    "(owner_id = ? "
    "OR EXISTS (SELECT 1 FROM srv_servers mgr_s "
    "WHERE mgr_s.id = thread_threads.server_id AND mgr_s.deleted = 0 "
    "AND mgr_s.owner_id = ?) "
    "OR EXISTS (SELECT 1 FROM srv_members mgr_m "
    "JOIN srv_member_roles mgr_mr ON mgr_mr.member_id = mgr_m.id "
    "JOIN srv_roles mgr_r ON mgr_r.id = mgr_mr.role_id "
    "WHERE mgr_m.server_id = thread_threads.server_id "
    "AND mgr_m.user_id = ? "
    "AND mgr_r.server_id = thread_threads.server_id "
    "AND mgr_r.deleted = 0 "
    "AND (mgr_r.permissions LIKE '%\"threads.manage\":true%' "
    "OR mgr_r.permissions LIKE '%\"threads.manage\": true%' "
    "OR mgr_r.permissions LIKE '%\"threads.*\":true%' "
    "OR mgr_r.permissions LIKE '%\"threads.*\": true%' "
    "OR mgr_r.permissions LIKE '%\"administrator\":true%' "
    "OR mgr_r.permissions LIKE '%\"administrator\": true%' "
    "OR mgr_r.permissions LIKE '%\"*\":true%' "
    "OR mgr_r.permissions LIKE '%\"*\": true%')) "
    # A channel-scoped member/role override can also carry threads.manage.
    # Override target ids are user ids for 'member' and role ids for 'role'.
    "OR EXISTS (SELECT 1 FROM srv_channel_overrides co "
    "WHERE co.channel_id = thread_threads.channel_id "
    "AND ((co.target_type = 'member' AND co.target_id = ?) "
    "OR (co.target_type = 'role' AND EXISTS (SELECT 1 FROM srv_members cm "
    "JOIN srv_member_roles mr ON mr.member_id = cm.id "
    "WHERE cm.server_id = thread_threads.server_id "
    "AND cm.user_id = ? AND mr.role_id = co.target_id))) "
    "AND (co.allow LIKE '%\"threads.manage\":true%' "
    "OR co.allow LIKE '%\"threads.manage\": true%')))"
)


def _thread_authority_params(user_id: int):
    uid = int(user_id)
    return (uid, uid, uid, uid, uid)


class ThreadStateMixin(ThreadProtocol):
    def _assert_thread_authority_at_write(self, user_id: int, thread_id: int) -> None:
        """Deny with no side effect if the actor lost authority since the gate.

        A no-op ``UPDATE`` is the atomic authority check: every driver in this
        codebase reports matched-row counts for ``UPDATE``. The WHERE
        re-derives both halves of the predicate from authoritative tables, so
        a concurrent ownership transfer or role revocation makes it match zero
        rows and we refuse before the state-changing UPDATE runs.
        """
        cursor = self._db.execute(
            f"UPDATE thread_threads SET id = id "
            f"WHERE id = ? AND {_THREAD_AUTHORITY_GUARD_SQL}",
            (int(thread_id), *_thread_authority_params(user_id)),
        )
        rowcount = getattr(cursor, "rowcount", None)
        if not isinstance(rowcount, int) or isinstance(rowcount, bool) or rowcount <= 0:
            raise PermissionDeniedError(
                "Thread ownership or role grant changed concurrently; "
                "refusing to archive",
                "threads.manage",
            )

    def _unarchive_thread_internal(self, thread_id: int) -> None:
        # Bump last_message_at to NOW in the same UPDATE that clears the
        # archived state: the auto-archive window is measured from
        # last_activity, so an explicitly unarchived (stale) thread would
        # otherwise be instantly re-archived by _check_auto_archive on the
        # very next read.
        # TOCTOU guard (M5): only flip ARCHIVED -> ACTIVE so a concurrent
        # archive/unarchive race resolves to exactly one winner instead of
        # last-writer-wins on stale state. A lost race is a harmless no-op;
        # callers re-read afterwards.
        self._db.execute(
            "UPDATE thread_threads SET state = ?, archived_at = NULL, "
            "last_message_at = ? WHERE id = ? AND state = ?",
            (
                ThreadState.ACTIVE.value,
                self._get_timestamp(),
                thread_id,
                ThreadState.ARCHIVED.value,
            ),
        )

    def archive_thread(self, user_id: int, thread_id: int) -> Thread:
        thread = _get_thread_internal(self._db, thread_id, self._encrypt_thread_names)
        if not thread:
            raise ThreadNotFoundError(f"Thread {thread_id} not found")

        if not self.can_manage_thread(user_id, thread_id):
            raise PermissionDeniedError("Cannot archive thread", "threads.manage")

        # Re-assert the full authority predicate at write time. The gate above
        # sampled it once; a concurrent ownership transfer or role revocation
        # in the gate->write window must abort before any state change.
        self._assert_thread_authority_at_write(user_id, thread_id)

        if thread.state == ThreadState.ARCHIVED:
            return thread

        now = self._get_timestamp()
        # TOCTOU guard (M5): only archive a non-archived thread. A
        # concurrent archiver that commits first makes this UPDATE match
        # zero rows; treat that as already-in-desired-state (re-read and
        # return, fail closed when the thread is gone) instead of blindly
        # overwriting archived_at on stale state.
        cursor = self._db.execute(
            "UPDATE thread_threads SET state = ?, archived_at = ? "
            "WHERE id = ? AND state != ?",
            (
                ThreadState.ARCHIVED.value,
                now,
                thread_id,
                ThreadState.ARCHIVED.value,
            ),
        )
        if getattr(cursor, "rowcount", 1) == 0:
            current = _get_thread_internal(
                self._db, thread_id, self._encrypt_thread_names
            )
            if current is None:
                raise ThreadNotFoundError(f"Thread {thread_id} not found")
            return current

        logger.debug(f"Thread {thread_id} archived by user {user_id}")

        result = self.get_thread(user_id, thread_id)
        assert result is not None
        return result

    def unarchive_thread(self, user_id: int, thread_id: int) -> Thread:
        thread = _get_thread_internal(self._db, thread_id, self._encrypt_thread_names)
        if not thread:
            raise ThreadNotFoundError(f"Thread {thread_id} not found")

        if not self.can_manage_thread(user_id, thread_id):
            raise PermissionDeniedError("Cannot unarchive thread", "threads.manage")

        # Re-assert the full authority predicate at write time. The gate above
        # sampled it once; a concurrent ownership transfer or role revocation
        # in the gate->write window must abort before any state change.
        self._assert_thread_authority_at_write(user_id, thread_id)

        if thread.state != ThreadState.ARCHIVED:
            return thread

        self._unarchive_thread_internal(thread_id)

        # Re-read after the conditional UPDATE: a lost concurrent race
        # leaves the row untouched, so return the current state (no-op
        # when already ACTIVE); fail closed when the thread is gone.
        current = _get_thread_internal(self._db, thread_id, self._encrypt_thread_names)
        if current is None:
            raise ThreadNotFoundError(f"Thread {thread_id} not found")

        logger.debug(f"Thread {thread_id} unarchived by user {user_id}")

        result = self.get_thread(user_id, thread_id)
        assert result is not None
        return result

    def lock_thread(self, user_id: int, thread_id: int) -> Thread:
        thread = _get_thread_internal(self._db, thread_id, self._encrypt_thread_names)
        if not thread:
            raise ThreadNotFoundError(f"Thread {thread_id} not found")

        if not self.can_manage_thread(user_id, thread_id):
            raise PermissionDeniedError("Cannot lock thread", "threads.manage")

        self._db.execute(
            "UPDATE thread_threads SET locked = 1 WHERE id = ?", (thread_id,)
        )

        logger.debug(f"Thread {thread_id} locked by user {user_id}")

        result = self.get_thread(user_id, thread_id)
        assert result is not None
        return result

    def unlock_thread(self, user_id: int, thread_id: int) -> Thread:
        thread = _get_thread_internal(self._db, thread_id, self._encrypt_thread_names)
        if not thread:
            raise ThreadNotFoundError(f"Thread {thread_id} not found")

        if not self.can_manage_thread(user_id, thread_id):
            raise PermissionDeniedError("Cannot unlock thread", "threads.manage")

        self._db.execute(
            "UPDATE thread_threads SET locked = 0 WHERE id = ?", (thread_id,)
        )

        logger.debug(f"Thread {thread_id} unlocked by user {user_id}")

        result = self.get_thread(user_id, thread_id)
        assert result is not None
        return result

    def update_thread(
        self,
        user_id: int,
        thread_id: int,
        name: Optional[str] = None,
        auto_archive_duration: Optional[AutoArchiveDuration] = None,
    ) -> Thread:
        thread = _get_thread_internal(self._db, thread_id, self._encrypt_thread_names)
        if not thread:
            raise ThreadNotFoundError(f"Thread {thread_id} not found")

        if not self.can_manage_thread(user_id, thread_id):
            raise PermissionDeniedError("Cannot update thread", "threads.manage")

        updates = []
        params = []

        if name is not None:
            name = self._validate_thread_name(name)
            if self._encrypt_thread_names:
                from src.utils.encryption import encrypt_data

                updates.append("name = ?")
                params.append("[encrypted]")
                updates.append("name_encrypted = ?")
                params.append(encrypt_data(name))
            else:
                updates.append("name = ?")
                params.append(name)
                updates.append("name_encrypted = ?")
                params.append(None)

        if auto_archive_duration is not None:
            updates.append("auto_archive_duration = ?")
            params.append(auto_archive_duration.value)

        if updates:
            params.append(thread_id)
            self._db.execute(
                f"UPDATE thread_threads SET {', '.join(updates)} WHERE id = ?",
                tuple(params),
            )

        logger.debug(f"Thread {thread_id} updated by user {user_id}")

        result = self.get_thread(user_id, thread_id)
        assert result is not None
        return result

    def delete_thread(self, user_id: int, thread_id: int) -> bool:
        thread = _get_thread_internal(self._db, thread_id, self._encrypt_thread_names)
        if not thread:
            raise ThreadNotFoundError(f"Thread {thread_id} not found")

        if not self.can_manage_thread(user_id, thread_id):
            raise PermissionDeniedError("Cannot delete thread", "threads.manage")

        self._db.execute(
            "UPDATE thread_threads SET deleted = 1 WHERE id = ?", (thread_id,)
        )

        # Invalidate the slowmode cache so a deleted thread's interval is
        # never served from cache post-delete.
        try:
            from src.core.database import cache_delete

            cache_delete(f"thread_slowmode:{thread_id}")
        except Exception as e:
            logger.debug(f"Failed to invalidate slowmode cache for {thread_id}: {e}")

        logger.debug(f"Thread {thread_id} deleted by user {user_id}")

        return True

    def delete_threads_for_channel(self, channel_id: int) -> List[int]:
        """Atomically cascade-delete every thread of a channel.

        Runs the full cleanup (thread_messages links, thread_members rows,
        ``deleted = 1`` tombstones and ``parent_message_id`` unlinking)
        inside ONE transaction so a mid-cascade failure leaves every
        thread intact instead of orphaning half-deleted rows.

        Returns:
            The ids of the threads that were deleted.
        """
        rows = self._db.fetch_all(
            "SELECT id FROM thread_threads WHERE channel_id = ? AND deleted = 0",
            (channel_id,),
        )
        thread_ids = [int(row["id"]) for row in rows]
        if not thread_ids:
            return []

        self._db.begin_transaction()
        try:
            # Chunked so the bind count per statement stays bounded no matter
            # how many threads the channel accumulated; all chunks still run
            # in the ONE transaction the docstring promises.
            for start in range(0, len(thread_ids), _CASCADE_CHUNK):
                chunk = thread_ids[start : start + _CASCADE_CHUNK]
                placeholders = ",".join("?" * len(chunk))
                self._db.execute(
                    f"DELETE FROM thread_messages WHERE thread_id IN ({placeholders})",
                    tuple(chunk),
                )
                self._db.execute(
                    f"DELETE FROM thread_members WHERE thread_id IN ({placeholders})",
                    tuple(chunk),
                )
                self._db.execute(
                    f"UPDATE thread_threads SET deleted = 1, parent_message_id = NULL "
                    f"WHERE id IN ({placeholders})",
                    tuple(chunk),
                )
            self._db.commit()
        except Exception:
            try:
                self._db.rollback()
            except Exception as rollback_exc:
                logger.error(
                    f"Failed to rollback thread cascade delete for channel "
                    f"{channel_id}: {rollback_exc}",
                )
                raise
            raise
        finally:
            # Post-delete (or post-failure) cache cleanup: never serve a
            # deleted thread's slowmode from cache.
            if thread_ids:
                try:
                    from src.core.database import cache_delete

                    for tid in thread_ids:
                        cache_delete(f"thread_slowmode:{tid}")
                except Exception as e:
                    logger.debug(
                        f"Failed to invalidate slowmode caches after cascade "
                        f"delete of channel {channel_id}: {e}"
                    )

        logger.debug(
            f"Cascade-deleted {len(thread_ids)} thread(s) for channel {channel_id}"
        )
        return thread_ids
