"""Closing, deleting, and expiring polls."""

import utils.logger as logger
from ...base import SnowflakeID

from ..exceptions import (
    PermissionDeniedError,
    PollEndedError,
    PollError,
    PollNotFoundError,
)
from ..limits import bound_timestamp
from ..models import Poll
from .base import PollManagerBase
from .post_gate import require_poll_post_access
from .message_identity import resolve_poll_message


# A single expiry sweep can span thousands of polls. Bound the claim
# statements so a burst of expiries cannot blow a driver's bind-variable
# limit or hold an unbounded parameter list in memory.
_SWEEP_BATCH_SIZE = 400


class LifecycleMixin(PollManagerBase):
    """Close, delete, and expire polls and broadcast the updates."""

    def close_poll(self, user_id: SnowflakeID, poll_id: SnowflakeID) -> Poll:
        """
        Close a poll early (creator only).

        Args:
            user_id: ID of user closing poll
            poll_id: ID of poll

        Returns:
            Updated Poll

        Raises:
            PollNotFoundError: Poll not found
            PermissionDeniedError: Not poll creator
            PollEndedError: Poll already ended
        """
        poll = self.get_poll(poll_id, user_id)
        if not poll:
            raise PollNotFoundError("Poll not found")

        # Closing is a write: require the live messages.send grant.
        require_poll_post_access(self, poll.message_id, user_id)

        # Normalize both sides to int (F10): SQLite returns ints while the
        # postgres driver returns strings, and a direct != comparison would
        # deny legitimate creators on postgres (fail-closed). Mirrors the
        # defensive int() cast used by get_voters.
        try:
            is_creator = int(poll.created_by) == int(user_id)
        except (TypeError, ValueError):
            is_creator = False
        if not is_creator:
            raise PermissionDeniedError("Only poll creator can close the poll")

        if poll.is_ended:
            raise PollEndedError("Poll has already ended")

        self._end_poll(poll_id)

        logger.debug(f"Poll {poll_id} closed by user {user_id}")

        self._emit_poll_update(poll, user_id, "close")

        result = self.get_poll(poll_id, user_id)
        if result is None:
            raise PollError("Failed to fetch poll after closing")
        return result

    def delete_poll(self, user_id: SnowflakeID, poll_id: SnowflakeID) -> bool:
        """
        Delete a poll (creator only).

        Args:
            user_id: ID of user deleting poll
            poll_id: ID of poll

        Returns:
            True if deleted

        Raises:
            PollNotFoundError: Poll not found
            PermissionDeniedError: Not poll creator
        """
        poll = self.get_poll(poll_id, user_id)
        if not poll:
            raise PollNotFoundError("Poll not found")

        # Deleting is a write: require the live messages.send grant too.
        require_poll_post_access(self, poll.message_id, user_id)

        # F10: normalize both sides to int (see close_poll) so the creator
        # check holds on both SQLite and postgres drivers.
        try:
            is_creator = int(poll.created_by) == int(user_id)
        except (TypeError, ValueError):
            is_creator = False
        if not is_creator:
            raise PermissionDeniedError("Only poll creator can delete the poll")

        # SECURITY: the cascade is ONE logical deletion. SQLite runs with
        # isolation_level=None (every execute() autocommits), so the old
        # back-to-back writes could leave a half-deleted poll when a later
        # DELETE failed -- e.g. votes/voters/options gone while the poll header
        # stayed live, or the header gone with orphaned child rows. The caller
        # was told the delete failed yet the stored poll was inconsistent.
        # Hold all four writes in ONE transaction and roll the whole cascade
        # back on any failure. Fall back to legacy autocommit only for DB
        # doubles/drivers without transaction control.
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            self._db.execute("DELETE FROM poll_votes WHERE poll_id = ?", (poll_id,))
            self._db.execute("DELETE FROM poll_voters WHERE poll_id = ?", (poll_id,))
            self._db.execute("DELETE FROM poll_options WHERE poll_id = ?", (poll_id,))
            self._db.execute("DELETE FROM poll_polls WHERE id = ?", (poll_id,))
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn:
                self._db.rollback()
            raise

        self._invalidate_poll_read_cache(poll_id)

        logger.debug(f"Poll {poll_id} deleted")
        return True

    def check_expired_polls(self) -> int:
        """
        Check for and end expired polls.

        Returns:
            Number of polls ended

        This should be called periodically by a background task.
        """
        now = self._get_timestamp()

        rows = self._db.fetch_all(
            """SELECT id, message_id, created_by FROM poll_polls
               WHERE ends_at IS NOT NULL AND ends_at <= ? AND ended_at IS NULL""",
            (now,),
        )

        if not rows:
            return 0

        # The old loop called _end_poll() once per row: one UPDATE *and one
        # full poll-read-cache clear* per poll, so a sweep over N expired
        # polls issued N writes and N whole-cache invalidations. Both collapse
        # to a bounded batch write and a single clear below.
        ended_at = bound_timestamp(now, "poll ended_at")
        ended_ids = self._end_expired_poll_batch(rows, ended_at)
        # clear() drops every viewer's cached body; doing it once per poll was
        # pure overhead (the first call already invalidated everything).
        self._invalidate_poll_read_cache()

        count = 0
        for row in rows:
            if int(row["id"]) not in ended_ids:
                # Another worker transitioned this poll between our SELECT
                # and the guarded UPDATE. It owns the POLL_UPDATE event, so
                # this sweep must not emit a second one or count it as ours.
                continue
            try:
                channel_id = None
                if self._messaging:
                    msg = self._messaging.get_message(
                        int(row["created_by"]), int(row["message_id"])
                    )
                    if msg is not None:
                        channel_id = getattr(msg, "conversation_id", None)
                from src.core.events.gateway_emit import emit_poll_update

                emit_poll_update(
                    poll_id=int(row["id"]),
                    message_id=int(row["message_id"]),
                    action="close",
                    actor_id=int(row["created_by"]),
                    is_ended=True,
                    channel_id=int(channel_id) if channel_id else None,
                )
            except Exception as e:  # pragma: no cover - defensive
                logger.debug(f"POLL_UPDATE emission failed for expired poll: {e}")
            count += 1

        if count > 0:
            logger.debug(f"Ended {count} expired polls")

        return count

    def _end_expired_poll_batch(self, rows, ended_at: SnowflakeID) -> set:
        """End every still-open poll in ``rows``; return the ids THIS sweep ended.

        Each chunk is claimed by ONE bounded
        ``UPDATE ... WHERE id IN (...) AND ended_at IS NULL RETURNING id``:
        the database flips every still-open row atomically and reports back
        exactly the ids this statement flipped, so a sibling worker that
        already transitioned a poll contributes no RETURNING row here and
        this sweep neither counts nor emits for it. Exactly one worker wins
        each poll and emits its POLL_UPDATE close event.

        The previous implementation ran ``execute_many`` and then re-read the
        still-open ids, treating every no-longer-open id as its own win.
        On a shared database two workers sweeping the same due rows BOTH
        passed that re-read -- a poll ended by the sibling is likewise no
        longer open -- so both emitted a duplicate close event per poll.
        """
        ids = [int(row["id"]) for row in rows]
        ended: set = set()
        for start in range(0, len(ids), _SWEEP_BATCH_SIZE):
            chunk = ids[start : start + _SWEEP_BATCH_SIZE]
            placeholders = ",".join("?" for _ in chunk)
            cursor = self._db.execute(
                "UPDATE poll_polls SET ended_at = ? "
                f"WHERE id IN ({placeholders}) AND ended_at IS NULL RETURNING id",
                (ended_at, *chunk),
            )
            ended.update(self._sweep_returning_ids(cursor, chunk, ended_at))
        return ended

    def _sweep_returning_ids(self, cursor, chunk, ended_at: SnowflakeID) -> set:
        """Ids one RETURNING claim actually flipped, intersected with ``chunk``.

        Fail closed: an unparsable RETURNING row is skipped (never emitted
        for), and only ids this sweep asked about can be reported as won.
        When the driver cannot surface RETURNING rows at all, fall back to
        a stamp re-read (``ended_at`` equals the value this sweep wrote) --
        the best attribution available on that path, and unreachable on the
        supported SQLite/Postgres backends the webhook retry claim uses.
        """
        raw_rows = None
        columns: list = []
        try:
            raw_rows = cursor.fetchall()
            columns = [d[0] for d in (cursor.description or [])]
        except Exception:
            raw_rows = None
        finally:
            try:
                cursor.close()
            except Exception:
                pass
            release = getattr(self._db, "_release_conn", None)
            if callable(release):
                try:
                    release()
                except Exception:
                    pass
        if raw_rows is None:
            placeholders = ",".join("?" for _ in chunk)
            stamp_rows = self._db.fetch_all(
                "SELECT id FROM poll_polls "
                f"WHERE ended_at = ? AND id IN ({placeholders})",
                (ended_at, *chunk),
            )
            won = set()
            for row in stamp_rows or []:
                try:
                    won.add(int(row["id"] if isinstance(row, dict) else row[0]))
                except Exception:
                    continue
            return won & set(chunk)
        won = set()
        for row in raw_rows:
            try:
                if hasattr(row, "keys"):
                    poll_id = dict(row)["id"]
                elif columns:
                    poll_id = dict(zip(columns, row)).get("id", row[0])
                else:
                    poll_id = row[0]
                won.add(int(poll_id))
            except Exception:
                continue
        return won & set(chunk)

    def _end_poll(self, poll_id: SnowflakeID):
        """Mark a poll as ended."""
        now = bound_timestamp(self._get_timestamp(), "poll ended_at")
        self._db.execute(
            "UPDATE poll_polls SET ended_at = ? WHERE id = ?", (now, poll_id)
        )
        # Ending a poll flips ``is_ended`` and, for AFTER_END polls, unlocks
        # results for this poll's viewers -- their cached bodies are now stale.
        self._invalidate_poll_read_cache(poll_id)

    def _emit_poll_update(
        self,
        poll: Poll,
        actor_id: SnowflakeID,
        action: str,
    ) -> None:
        """Broadcast a POLL_UPDATE gateway event for a poll mutation.

        The payload intentionally carries NO vote counts: result
        visibility is per-viewer (AFTER_VOTE / AFTER_END), so counts are
        resolved by each client refetching ``GET /polls/{id}/results``
        with its own credentials. Emission is best-effort and never
        raises.
        """
        try:
            channel_id = None
            if self._messaging:
                msg = resolve_poll_message(
                    self._messaging, int(actor_id), poll.message_id
                )
                if msg is not None:
                    channel_id = getattr(msg, "conversation_id", None)
            from src.core.events.gateway_emit import emit_poll_update

            emit_poll_update(
                poll_id=int(poll.id),
                message_id=int(poll.message_id),
                action=action,
                actor_id=int(actor_id),
                is_ended=bool(poll.is_ended),
                channel_id=int(channel_id) if channel_id else None,
            )
        except Exception as e:  # pragma: no cover - defensive
            logger.debug(f"Failed to emit POLL_UPDATE for poll {poll.id}: {e}")
