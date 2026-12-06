from typing import Optional, Dict

from src.core.base import SnowflakeID
from ..models import UnreadCount


from .protocol import NotificationProtocol


# Bound the IN clause of the bulk counter decrement. A single "mark channel /
# server / thread read" can span thousands of conversations on a busy server;
# one bind variable per conversation would blow SQLite's variable cap (and
# Postgres' parameter limit) just like the other bulk lookups in this codebase.
_BULK_DECREMENT_CHUNK_SIZE = 400


class UnreadMixin(NotificationProtocol):
    def _update_unread_count(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        server_id: Optional[SnowflakeID],
        channel_id: Optional[SnowflakeID],
        is_mention: bool = False,
    ):
        now = self._get_timestamp()

        existing = self._db.fetch_one(
            "SELECT id FROM notif_unread WHERE user_id = ? AND conversation_id = ?",
            (user_id, conversation_id),
        )

        mention_delta = 1 if is_mention else 0
        if existing:
            # Increment in SQL, never from a value fetched earlier. The old
            # read-modify-write computed the new totals in Python from a stale
            # SELECT and wrote them back absolutely: under --scale backend=N
            # two workers bumping the same (user, conversation) row could read
            # the same snapshot and the second UPDATE silently overwrote the
            # first worker's increment (a lost update on the shared badge).
            # ``col = col + N`` is atomic on the row, matching the bulk fan-out
            # path (_bump_unread_counts_bulk). Scope the write by user AND
            # conversation so a row reassigned between the read and the write
            # is a no-op.
            self._db.execute(
                "UPDATE notif_unread SET unread_count = unread_count + 1, "
                "mention_count = mention_count + ?, updated_at = ? "
                "WHERE id = ? AND user_id = ? AND conversation_id = ?",
                (mention_delta, now, existing["id"], user_id, conversation_id),
            )
        else:
            unread_id = self._generate_id()
            # INSERT OR IGNORE (translated to ON CONFLICT DO NOTHING on
            # Postgres) closes the check-then-insert race: if another worker
            # created the row after our SELECT, its increment stands rather
            # than a duplicate row or an IntegrityError. Same rule as the
            # bulk path -- a rare undercount is safe, a cross-user write is not.
            self._db.execute(
                """INSERT OR IGNORE INTO notif_unread
                   (id, user_id, conversation_id, server_id, channel_id, unread_count, mention_count, updated_at)
                   VALUES (?, ?, ?, ?, ?, 1, ?, ?)""",
                (
                    unread_id,
                    user_id,
                    conversation_id,
                    server_id,
                    channel_id,
                    mention_delta,
                    now,
                ),
            )

    def _decrement_mention_count(
        self, user_id: SnowflakeID, conversation_id: SnowflakeID, amount: int = 1
    ):
        # ``CASE WHEN col > ? THEN col - ? ELSE 0 END`` clamps at zero without
        # SQLite's two-argument ``MAX()`` (which PostgreSQL rejects as an
        # aggregate) AND applies the subtraction to the row's CURRENT value in
        # the same statement. The old SELECT-then-absolute-UPDATE was a
        # read-modify-write across workers: a sibling worker's increment that
        # landed between our read and our write was overwritten by the stale
        # absolute value (a lost update on the shared badge). Owner scoping
        # stays in the predicate, so a row reassigned between statements can
        # never be touched cross-user.
        self._db.execute(
            "UPDATE notif_unread SET mention_count = "
            "CASE WHEN mention_count > ? THEN mention_count - ? ELSE 0 END "
            "WHERE user_id = ? AND conversation_id = ?",
            (amount, amount, user_id, conversation_id),
        )

    def _decrement_unread_count(
        self, user_id: SnowflakeID, conversation_id: SnowflakeID, amount: int = 1
    ):
        # See ``_decrement_mention_count``: relative, portable clamp instead of
        # a read-modify-write that loses a sibling worker's increment.
        self._db.execute(
            "UPDATE notif_unread SET unread_count = "
            "CASE WHEN unread_count > ? THEN unread_count - ? ELSE 0 END "
            "WHERE user_id = ? AND conversation_id = ?",
            (amount, amount, user_id, conversation_id),
        )

    def _decrement_unread_conversation_counts(
        self,
        user_id: SnowflakeID,
        conversation_amounts: Dict[SnowflakeID, tuple],
    ) -> None:
        """Clamp-decrement both counters for many conversations in bounded queries.

        ``conversation_amounts`` maps ``conversation_id -> (mention_amount,
        unread_amount)``. The old per-conversation loops in the mark-read paths
        called ``_decrement_mention_count`` and ``_decrement_unread_count``, each
        of which did its own SELECT + UPDATE: 4 statements per conversation, so
        "mark this channel read" degraded linearly with the number of
        conversations a recipient had unread messages in. Both counters live on
        the same ``notif_unread`` row, so one scoped read and one batched write
        are enough.

        Ownership is enforced on BOTH sides: the SELECT restricts rows to
        ``user_id`` (so a foreign conversation can never be read), and every
        UPDATE carries ``AND user_id = ?`` as well as the row id (so a row
        reassigned between the read and the write is a no-op). A caller can
        therefore only ever adjust counts for its own conversations. The
        subtraction is relative (``CASE WHEN col > ? THEN col - ? ELSE 0 END``)
        so a sibling worker's increment that lands between the read and the
        write is not overwritten by a stale absolute value, and the CASE clamp
        stays portable to PostgreSQL (which rejects SQLite's two-argument
        ``MAX``).
        """
        if not conversation_amounts:
            return

        items = list(conversation_amounts.items())
        updates = []
        for start in range(0, len(items), _BULK_DECREMENT_CHUNK_SIZE):
            chunk = items[start : start + _BULK_DECREMENT_CHUNK_SIZE]
            conv_ids = [conversation_id for conversation_id, _ in chunk]
            placeholders = ",".join("?" for _ in conv_ids)
            rows = self._db.fetch_all(
                "SELECT id, conversation_id "
                f"FROM notif_unread WHERE user_id = ? AND conversation_id IN ({placeholders})",
                (user_id, *conv_ids),
            )
            by_conversation = {row["conversation_id"]: row for row in rows}
            for conversation_id, (mention_amount, unread_amount) in chunk:
                row = by_conversation.get(conversation_id)
                if row is None:
                    continue
                updates.append(
                    (
                        mention_amount,
                        mention_amount,
                        unread_amount,
                        unread_amount,
                        row["id"],
                        user_id,
                    )
                )

        if updates:
            self._db.execute_many(
                "UPDATE notif_unread SET "
                "mention_count = CASE WHEN mention_count > ? THEN mention_count - ? ELSE 0 END, "
                "unread_count = CASE WHEN unread_count > ? THEN unread_count - ? ELSE 0 END "
                "WHERE id = ? AND user_id = ?",
                updates,
            )

    def get_unread_totals(
        self, user_id: SnowflakeID, server_id: Optional[SnowflakeID] = None
    ) -> UnreadCount:
        """Return both user-scoped unread aggregates in a single read.

        Listing callers historically fetched the mention counter and the
        unread counter with two near-identical queries against ``notif_unread``.
        Both aggregates are user-scoped (optionally server-scoped) and encode
        the same read-state counters, so one grouped SELECT is enough. Keeping
        the scope predicate identical to the legacy helpers is what prevents a
        batched read from leaking another user's counters.

        Rows are kept after their counters reach zero (the decrements clamp,
        they do not delete), so the user's row set grows with every
        conversation ever seen. The ``> 0`` predicate contributes nothing to
        either SUM but lets the partial ``idx_notif_unread_user_nonzero``
        covering index serve the read, keeping the badge aggregate
        proportional to the live unread set instead of that whole history.
        """
        if server_id:
            row = self._db.fetch_one(
                """SELECT COALESCE(SUM(unread_count), 0) as total, COALESCE(SUM(mention_count), 0) as mentions
                   FROM notif_unread WHERE user_id = ? AND server_id = ?
                   AND (unread_count > 0 OR mention_count > 0)""",
                (user_id, server_id),
            )
        else:
            row = self._db.fetch_one(
                """SELECT COALESCE(SUM(unread_count), 0) as total, COALESCE(SUM(mention_count), 0) as mentions
                   FROM notif_unread WHERE user_id = ?
                   AND (unread_count > 0 OR mention_count > 0)""",
                (user_id,),
            )

        return UnreadCount(
            user_id=user_id,
            conversation_id=0,
            unread_count=row["total"] if row else 0,
            mention_count=row["mentions"] if row else 0,
            server_id=server_id,
        )

    def get_unread_count(
        self, user_id: SnowflakeID, server_id: Optional[SnowflakeID] = None
    ) -> UnreadCount:
        return self.get_unread_totals(user_id, server_id)

    def get_unread_counts(self, user_id: SnowflakeID) -> Dict[SnowflakeID, UnreadCount]:
        rows = self._db.fetch_all(
            """SELECT conversation_id, server_id, channel_id, unread_count, mention_count
               FROM notif_unread WHERE user_id = ? AND (unread_count > 0 OR mention_count > 0)""",
            (user_id,),
        )

        counts = {}
        for row in rows:
            conv_id = row["conversation_id"]
            counts[conv_id] = UnreadCount(
                user_id=user_id,
                conversation_id=conv_id,
                unread_count=row["unread_count"],
                mention_count=row["mention_count"],
                server_id=row["server_id"],
                channel_id=row["channel_id"],
            )

        return counts

    def get_mention_count(
        self, user_id: SnowflakeID, server_id: Optional[SnowflakeID] = None
    ) -> int:
        return self.get_unread_totals(user_id, server_id).mention_count
