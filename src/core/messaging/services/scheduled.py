"""
Scheduled message service - Business logic for scheduled messages.

Handles creating, listing, canceling, and dispatching scheduled messages
with proper validation and permission checks.
"""

import time
import inspect
import json
import threading
from typing import Optional, List, Dict, Any

import utils.logger as logger
from src.core.base import SnowflakeID
from src.utils.encryption import generate_snowflake_id

# ``msg_scheduled`` columns in schema order (see ``src/core/messaging/schema.py``).
# ``fetch_one``/``fetch_all`` may return a mapping or a bare tuple depending on
# the database adapter (see docs/admin-hardening.md); tuple rows from
# ``SELECT *`` follow this order.
_SCHEDULED_COLUMNS = (
    "id",
    "conversation_id",
    "author_id",
    "content",
    "scheduled_at",
    "status",
    "message_id",
    "created_at",
    "updated_at",
    "attachments",
    "attempts",
    "next_retry_at",
)


def _scheduled_row_to_dict(row) -> Dict[str, Any]:
    """Normalise a mapping or tuple ``SELECT *`` row to a dict."""
    if isinstance(row, dict):
        return dict(row)
    return dict(zip(_SCHEDULED_COLUMNS, row))


def _row_author_matches(author_id: Any, user_id: Any) -> bool:
    """Whether a ``msg_scheduled`` row proves the actor wrote it.

    ``author_id`` is projected straight from the authoritative
    ``msg_scheduled.author_id`` column. A loose ``==``/``!=`` let a
    malformed-but-coercible value (``100.0`` for actor 100, ``True`` for
    actor 1) attest to a stranger's identity, letting them read or cancel
    another user's scheduled message. Only a genuine integer id from the
    row may attest to ownership; ``type()`` (not ``isinstance``) also
    rejects ``bool``. Fail closed on every other shape.
    """
    return type(author_id) is int and author_id == user_id


class ScheduledMessageService:
    """Service for managing scheduled messages."""

    MAX_SCHEDULED_PER_USER = 50
    # A hard upper bound on a single listing. Only 50 pending messages are
    # allowed per user, but cancelled/dispatched rows accumulate forever; an
    # unbounded ``limit`` on those could dump the user's entire history (and
    # each row carries the scheduled plaintext) in one read.
    MAX_LIST_LIMIT = 200
    # One dispatch tick never scans or accumulates more than this many rows,
    # so a backlog can never turn into an unbounded full-table read/result list.
    MAX_DUE_BATCH = 100
    MAX_DISPATCH_PER_TICK = 100
    MAX_DELIVERY_ATTEMPTS = 5
    RETRY_BASE_DELAY_MS = 60_000
    RETRY_MAX_DELAY_MS = 24 * 3600 * 1000
    MIN_SCHEDULE_AHEAD_MS = 60000  # 1 minute minimum
    MAX_SCHEDULE_AHEAD_MS = 7 * 24 * 3600 * 1000  # 7 days maximum

    # Multi-node dispatch safety. Every API/worker node runs the same cron
    # against the SAME database. ``get_due_messages()`` is only a hint: two
    # nodes can both read the same 'pending' row before either writes. Without
    # an atomic claim both would call ``send_message`` (posting the content
    # twice) and both would then mark it dispatched. The claim below is one
    # conditional UPDATE, so exactly one node can flip a row out of 'pending'
    # and become its sender. A node that crashes between claim and completion
    # leaves the row in 'dispatching'; this lease bounds how long until another
    # node may reclaim it (at-least-once delivery, never a permanent loss).
    DISPATCH_LEASE_MS = 5 * 60 * 1000

    def __init__(self, db, participant_svc=None):
        self._db = db
        self._participant_svc = participant_svc

    def _get_timestamp(self) -> int:
        return int(time.time() * 1000)

    def _generate_id(self) -> int:
        return generate_snowflake_id()

    def _assert_channel_post_access(
        self, conversation_id: SnowflakeID, user_id: SnowflakeID
    ) -> None:
        """Apply the live send path's channel gate before storing content.

        ``is_participant`` proves DM participation or membership in the
        conversation's server, but not that the caller may view or post in the
        specific channel backing this conversation. The normal send route
        resolves the channel with ``get_channel`` (membership + channels.view),
        rejects timed-out members, and checks the server permission set. A
        scheduled message is dispatched later through the messaging layer,
        whose only gate is that same membership-only check, so without this
        guard a member could queue content into a channel they cannot post to.
        Deny whenever the channel/permission data cannot be resolved rather
        than treating an unavailable checker as permission.

        The reverse lookup must recognise BOTH id forms. Besides the linked
        ``conversation_id``, these APIs also accept a server channel's own
        ``id`` in the conversation slot (``ParticipantService.is_participant``
        falls back to ``srv_channels WHERE conversation_id = ? OR id = ?``,
        and the poll/bookmark/attachment gates probe for that alias). A lookup
        keyed only on ``conversation_id`` misses that alias, skips this gate
        entirely, and lets a member denied view/send queue content that
        dispatch later posts through the membership-only send path. Resolve
        the authoritative channel row by either id so the same live gate is
        applied to both create and dispatch.
        """
        try:
            channel_row = self._db.fetch_one(
                "SELECT id, server_id FROM srv_channels "
                "WHERE (conversation_id = ? OR id = ?) AND deleted = 0 LIMIT 1",
                (conversation_id, conversation_id),
            )
        except Exception:
            raise PermissionError("Cannot verify channel access")
        if not channel_row:
            # DM / group conversation: no separate channel grant applies and
            # participation has already been verified by the caller.
            return
        channel_id = (
            channel_row["id"] if isinstance(channel_row, dict) else channel_row[0]
        )
        server_id = (
            channel_row["server_id"]
            if isinstance(channel_row, dict)
            else channel_row[1]
        )
        if not channel_id or not server_id:
            raise PermissionError("Cannot verify channel access")

        try:
            import src.api as api

            servers = api.get_servers()
        except Exception:
            raise PermissionError("Cannot verify channel access")
        if servers is None:
            raise PermissionError("Cannot verify channel access")
        try:
            # Reuse the srv_channels row resolved above for the visibility
            # decision. get_channel(channel_id, user_id) used to re-read that
            # identical row only to enforce membership + channels.view; the
            # row-accepting gate makes the same decision without a second
            # point read. Stub servers modules that predate the helper keep
            # the authoritative get_channel path.
            visible = None
            row_gate = getattr(servers, "channel_row_visible", None)
            if callable(row_gate):
                try:
                    takes_row = "channel_row" in inspect.signature(row_gate).parameters
                except (TypeError, ValueError):
                    takes_row = False
                if takes_row:
                    try:
                        visible = bool(row_gate(channel_row, user_id))
                    except Exception:
                        visible = None
            if visible is None:
                # get_channel enforces membership and channels.view for this
                # exact caller; a restricted channel resolves to None.
                visible = servers.get_channel(channel_id, user_id) is not None
            if not visible:
                raise PermissionError("Cannot post to this channel")
            if servers.is_timed_out(user_id, server_id):
                raise PermissionError("Timed out in this server")
            permissions = servers.get_permissions(user_id, server_id, channel_id)
            if not permissions or not permissions.get("messages.send", False):
                raise PermissionError("Missing messages.send permission")
        except PermissionError:
            raise
        except Exception:
            raise PermissionError("Cannot verify channel access")

    def _assert_author_active(self, author_id: SnowflakeID) -> None:
        """Deny dispatch when the scheduled author's account is no longer active.

        HTTP writes re-check ``account_locked`` / ``deletion_status`` through
        ``get_current_user`` on every request, but a scheduled message is
        delivered later by a worker that bypasses HTTP authentication. An
        admin suspension/lock (``account_locked = 1``) or a deletion freeze
        (``deletion_status`` frozen/purged) retires the author's right to act
        on EVERY worker and is not reflected in server membership or channel
        permissions. Re-read the author's live state from the authoritative DB
        at execution time and fail closed on an explicit non-active state or a
        DB error. A genuinely missing account row leaves the membership and
        channel gates above as the authority (a deleted user is not a member).
        """
        try:
            row = self._db.fetch_one(
                "SELECT account_locked, deletion_status FROM auth_users WHERE id = ?",
                (author_id,),
            )
        except Exception:
            raise PermissionError("Cannot verify scheduled-message author state")
        if row is None:
            return
        if isinstance(row, dict):
            locked = row.get("account_locked")
            deletion_status = row.get("deletion_status")
        else:
            locked = row[0] if len(row) > 0 else None
            deletion_status = row[1] if len(row) > 1 else None
        if bool(locked):
            raise PermissionError("Scheduled-message author is suspended")
        if str(deletion_status or "active").lower() not in ("active", "none", ""):
            raise PermissionError("Scheduled-message author account is not active")

    def create_scheduled_message(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        content: str,
        scheduled_at: int,
        attachments: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """
        Schedule a message for future delivery.

        Args:
            user_id: ID of the user scheduling the message
            conversation_id: ID of the target conversation
            content: Message content
            scheduled_at: Timestamp (ms) when to send
            attachments: Optional attachments metadata

        Returns:
            Scheduled message record dict
        """
        now = self._get_timestamp()

        # Validate scheduled time
        if scheduled_at < now + self.MIN_SCHEDULE_AHEAD_MS:
            raise ValueError("Scheduled time must be at least 1 minute in the future")
        if scheduled_at > now + self.MAX_SCHEDULE_AHEAD_MS:
            raise ValueError("Scheduled time cannot be more than 7 days in the future")

        # Check user limit
        count_row = self._db.fetch_one(
            "SELECT COUNT(*) as count FROM msg_scheduled WHERE author_id = ? AND status = 'pending'",
            (user_id,),
        )
        # ``SELECT COUNT(*) ...`` yields a single-column row; read it by
        # position when the adapter returns tuples instead of mappings
        # (see docs/admin-hardening.md).
        if count_row is None:
            count = 0
        elif isinstance(count_row, dict):
            count = count_row["count"]
        else:
            count = count_row[0]
        if count >= self.MAX_SCHEDULED_PER_USER:
            raise ValueError(
                f"Maximum {self.MAX_SCHEDULED_PER_USER} scheduled messages per user"
            )

        # Authorization must fail closed. This check used to be guarded by
        # ``if self._participant_svc``: when the messaging module was not
        # initialised (or a manager implementation lacked the participant
        # service), it was skipped entirely and any authenticated user could
        # schedule a message into a conversation they do not belong to. Every
        # other messaging write path denies when the checker is unavailable.
        if not self._participant_svc:
            raise PermissionError("Cannot verify conversation participation")
        if not self._participant_svc.is_participant(conversation_id, user_id):
            raise PermissionError("Not a participant in this conversation")

        # Membership alone is not posting permission: a server member may not
        # be allowed to view/post in this particular channel. Enforce the same
        # channel gate the live send path uses before persisting content that
        # dispatch will deliver through a membership-only send path.
        self._assert_channel_post_access(conversation_id, user_id)

        msg_id = self._generate_id()
        attachments_json = json.dumps(attachments) if attachments else None
        # The COUNT read above is only a fast path: two concurrent creators can
        # both observe a free slot. The INSERT carries the count guard so the
        # quota is enforced atomically by the database at write time; a losing
        # writer gets rowcount == 0 and is rejected.
        cursor = self._db.execute(
            """INSERT INTO msg_scheduled
               (id, conversation_id, author_id, content, scheduled_at, status, created_at, updated_at, attachments, attempts, next_retry_at)
               SELECT ?, ?, ?, ?, ?, 'pending', ?, ?, ?, 0, NULL
               WHERE (SELECT COUNT(*) FROM msg_scheduled
                      WHERE author_id = ? AND status = 'pending') < ?""",
            (
                msg_id,
                conversation_id,
                user_id,
                content,
                scheduled_at,
                now,
                now,
                attachments_json,
                user_id,
                self.MAX_SCHEDULED_PER_USER,
            ),
        )
        if getattr(cursor, "rowcount", 1) == 0:
            raise ValueError(
                f"Maximum {self.MAX_SCHEDULED_PER_USER} scheduled messages per user"
            )

        logger.debug(
            f"Scheduled message {msg_id} created by user {user_id} for {scheduled_at}"
        )
        result = self.get_scheduled_message(msg_id, user_id)
        return result if result else {}

    def get_scheduled_message(
        self, scheduled_id: SnowflakeID, user_id: SnowflakeID
    ) -> Optional[Dict[str, Any]]:
        """Get a scheduled message by ID."""
        row = self._db.fetch_one(
            "SELECT * FROM msg_scheduled WHERE id = ?", (scheduled_id,)
        )
        if not row:
            return None
        data = _scheduled_row_to_dict(row)
        # Verify ownership: only a genuine integer row author id proves it.
        if not _row_author_matches(data["author_id"], user_id):
            return None
        if data.get("attachments") and isinstance(data["attachments"], str):
            try:
                data["attachments"] = json.loads(data["attachments"])
            except (json.JSONDecodeError, TypeError):
                data["attachments"] = None
        return data

    def list_scheduled_messages(
        self,
        user_id: SnowflakeID,
        conversation_id: Optional[SnowflakeID] = None,
        status: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """List scheduled messages for a user."""
        # Clamp on BOTH sides. SQLite treats LIMIT -1 as *unlimited*, so a
        # negative limit dumped the list; an arbitrarily large positive limit
        # (e.g. 10**12) did the same by bypassing the page cap from above.
        try:
            requested = int(limit)
        except (TypeError, ValueError):
            requested = 0
        limit = max(0, min(requested, self.MAX_LIST_LIMIT))
        query = "SELECT * FROM msg_scheduled WHERE author_id = ?"
        params: list = [user_id]

        if conversation_id:
            query += " AND conversation_id = ?"
            params.append(conversation_id)
        if status:
            query += " AND status = ?"
            params.append(status)

        query += " ORDER BY scheduled_at ASC LIMIT ?"
        params.append(limit)

        rows = self._db.fetch_all(query, tuple(params))
        results = []
        for row in rows:
            data = _scheduled_row_to_dict(row)
            if data.get("attachments") and isinstance(data["attachments"], str):
                try:
                    data["attachments"] = json.loads(data["attachments"])
                except (json.JSONDecodeError, TypeError):
                    data["attachments"] = None
            results.append(data)
        return results

    def cancel_scheduled_message(
        self, scheduled_id: SnowflakeID, user_id: SnowflakeID
    ) -> bool:
        """Cancel a pending scheduled message."""
        row = self._db.fetch_one(
            "SELECT author_id, status FROM msg_scheduled WHERE id = ?",
            (scheduled_id,),
        )
        if not row:
            raise ValueError("Scheduled message not found")
        # ``SELECT author_id, status`` -- read by position for tuple-row
        # adapters (see docs/admin-hardening.md).
        author_id = row["author_id"] if isinstance(row, dict) else row[0]
        status = row["status"] if isinstance(row, dict) else row[1]
        if not _row_author_matches(author_id, user_id):
            raise PermissionError("Not the author of this scheduled message")
        if status != "pending":
            raise ValueError("Can only cancel pending scheduled messages")

        now = self._get_timestamp()
        # ``author_id`` and ``status`` were read above, but either can rotate
        # before this write (a reassignment or a concurrent dispatch claim).
        # Recompute both predicates in SQL so a stale reader cannot cancel a
        # message that is no longer theirs or no longer pending: no row -> deny.
        cursor = self._db.execute(
            "UPDATE msg_scheduled SET status = 'cancelled', updated_at = ? "
            "WHERE id = ? AND author_id = ? AND status = 'pending'",
            (now, scheduled_id, user_id),
        )
        rowcount = getattr(cursor, "rowcount", None)
        if not isinstance(rowcount, int) or isinstance(rowcount, bool) or rowcount < 1:
            raise PermissionError(
                "Scheduled message ownership or state changed concurrently; "
                "refusing to cancel"
            )
        logger.debug(f"Scheduled message {scheduled_id} cancelled by user {user_id}")
        return True

    def get_due_messages(
        self, after_id: Optional[int] = None, limit: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        """Get a bounded, keyset-ordered page of due scheduled messages.

        The old query had no LIMIT and no ORDER BY, so every tick scanned the
        whole pending table. Order by ``(scheduled_at, id)`` so the composite
        ``idx_msg_sched_due`` index serves the scan, and use ``id > after_id``
        as a stable keyset cursor instead of an OFFSET. Retry-eligible failed
        rows are included so bounded exponential backoff can re-queue them.

        The single ``status = 'pending' OR (status = 'failed' AND ...)``
        predicate defeated that index: SQLite planned a MULTI-INDEX OR over
        the single-column ``status`` index and a temp B-tree sort, so an idle
        tick still read every pending row (including ones scheduled days
        ahead) and every failed row. Splitting the two status arms into their
        own index-ordered subqueries keeps the exact same result set (they
        are disjoint by status, the union is re-ordered and re-capped below)
        while each arm is confined to already-due rows by
        ``(status, scheduled_at, id)`` instead of reading its whole status
        range.
        """
        now = self._get_timestamp()
        if limit is None:
            batch = self.MAX_DUE_BATCH
        else:
            try:
                batch = int(limit)
            except (TypeError, ValueError):
                batch = self.MAX_DUE_BATCH
        batch = max(1, min(batch, self.MAX_DUE_BATCH))
        cursor = -1 if after_id is None else after_id
        rows = self._db.fetch_all(
            "SELECT * FROM ("
            " SELECT * FROM msg_scheduled"
            " WHERE status = 'pending' AND scheduled_at <= ? AND id > ?"
            " ORDER BY scheduled_at ASC, id ASC LIMIT ?"
            ") AS due_pending"
            " UNION ALL "
            "SELECT * FROM ("
            " SELECT * FROM msg_scheduled"
            " WHERE status = 'failed' AND attempts < ?"
            " AND next_retry_at IS NOT NULL AND next_retry_at <= ?"
            " AND scheduled_at <= ? AND id > ?"
            " ORDER BY scheduled_at ASC, id ASC LIMIT ?"
            ") AS due_retry"
            " ORDER BY scheduled_at ASC, id ASC LIMIT ?",
            (
                now,
                cursor,
                batch,
                self.MAX_DELIVERY_ATTEMPTS,
                now,
                now,
                cursor,
                batch,
                batch,
            ),
        )
        return [_scheduled_row_to_dict(row) for row in rows]

    def _claim_for_dispatch(self, scheduled_id: SnowflakeID) -> bool:
        """Atomically claim a due row for THIS node.

        Returns ``True`` only when this caller flipped a still-'pending' row
        into 'dispatching' (an affirmative affected-row count). A sibling node
        racing on the same row sees rowcount 0 and skips it, so the scheduled
        message is posted at most once even when several nodes run the cron
        concurrently.

        Fail closed: a driver that cannot report an affected-row count must
        NOT be treated as having won the claim -- that would let every node
        post. This mirrors the single-use token guards in the auth/OAuth layers
        (conditional UPDATE + rowcount guard).
        """
        now = self._get_timestamp()
        cursor = self._db.execute(
            "UPDATE msg_scheduled SET status = 'dispatching', updated_at = ? "
            "WHERE id = ? AND status = 'pending'",
            (now, scheduled_id),
        )
        rowcount = getattr(cursor, "rowcount", None)
        return (
            isinstance(rowcount, int)
            and not isinstance(rowcount, bool)
            and rowcount >= 1
        )

    def _reclaim_expired_claims(self) -> None:
        """Release claims whose lease expired (a node died mid-dispatch).

        The UPDATE is idempotent and bounded by the lease, so a live claim
        (recent ``updated_at``) is never stolen. Two nodes reclaiming the same
        stale row both reset it to 'pending', but the subsequent atomic claim
        still elects exactly one sender.
        """
        cutoff = self._get_timestamp() - self.DISPATCH_LEASE_MS
        self._db.execute(
            "UPDATE msg_scheduled SET status = 'pending' "
            "WHERE status = 'dispatching' AND updated_at <= ?",
            (cutoff,),
        )

    def _claim_due(
        self, scheduled_id: SnowflakeID, *, claim_stamp: Optional[int] = None
    ) -> bool:
        """Atomically claim a due row before sending it.

        The guarded UPDATE is the compare-and-swap: a worker wins the row only
        if it is still pending (or a retry-eligible failed row whose backoff
        has elapsed) at write time. ``rowcount == 0`` means another worker (or
        a restarted one) already took it, so this caller must not send -- fail
        closed instead of duplicating the send. A driver that cannot report an
        affected-row count is likewise NOT a winner (the same strict guard the
        single-use token layers use), otherwise every node would post.

        ``claim_stamp`` is the exact ``updated_at`` value written by this claim.
        The caller threads it into the completion writes so a worker whose
        lease lapsed cannot ack/re-fail a row a sibling has re-claimed.
        """
        now = self._get_timestamp() if claim_stamp is None else claim_stamp
        cursor = self._db.execute(
            "UPDATE msg_scheduled SET status = 'dispatching', updated_at = ? "
            "WHERE id = ? AND (status = 'pending' OR "
            "(status = 'failed' AND attempts < ? "
            "AND next_retry_at IS NOT NULL AND next_retry_at <= ?))",
            (now, scheduled_id, self.MAX_DELIVERY_ATTEMPTS, now),
        )
        rowcount = getattr(cursor, "rowcount", None)
        return (
            isinstance(rowcount, int)
            and not isinstance(rowcount, bool)
            and rowcount >= 1
        )

    def mark_dispatched(
        self,
        scheduled_id: SnowflakeID,
        message_id: Optional[SnowflakeID],
        *,
        claim_stamp: Optional[int] = None,
    ) -> None:
        """Mark an already-claimed scheduled message as dispatched.

        ``message_id`` may be ``None`` when the messaging layer accepted the
        send but returned no id. The row is still resolved: leaving it in
        'dispatching' would let the lease expire and a sibling node post the
        same content again.

        When ``claim_stamp`` is given, the write is a compare-and-swap on the
        value this worker wrote when it claimed the row. A worker that held a
        now-expired lease must not flip a row that a sibling re-claimed and is
        still dispatching.
        """
        now = self._get_timestamp()
        query = (
            "UPDATE msg_scheduled SET status = 'dispatched', message_id = ?, "
            "updated_at = ? WHERE id = ? AND status = 'dispatching'"
        )
        params: list = [message_id, now, scheduled_id]
        if claim_stamp is not None:
            query += " AND updated_at = ?"
            params.append(claim_stamp)
        self._db.execute(query, tuple(params))

    def dispatch_due_messages(self, messaging_module=None) -> List[Dict[str, Any]]:
        """
        Dispatch all scheduled messages that are due for delivery.

        Should be called periodically by a scheduler/cron task.
        Processes due messages in order of scheduled_at, creates actual
        messages via the messaging module, and updates the scheduled
        message status.

        Args:
            messaging_module: Optional messaging module for sending messages.
                If not provided, attempts to use api.get_messaging().

        Returns:
            List of dispatch result dicts with 'scheduled_id', 'message_id', 'status'
        """
        # Reclaim rows orphaned by a node that died after claiming them, THEN
        # read the pending set. The reclaim UPDATE is idempotent; the atomic
        # claim below still elects exactly one sender when several nodes read
        # the same pending row in the same cron tick.
        self._reclaim_expired_claims()
        due_messages = self.get_due_messages()
        if not due_messages:
            return []

        # Resolve messaging module if not provided
        if messaging_module is None:
            try:
                import src.api as api

                messaging_module = api.get_messaging()
            except Exception:
                logger.error(
                    "Cannot dispatch scheduled messages: messaging module unavailable"
                )
                return []
        if messaging_module is None:
            # Resolved but absent: never claim a row we have no sender for.
            # A claim made here would sit in 'dispatching' until its lease
            # lapsed, wasting a dispatch slot on every cycle.
            logger.error(
                "Cannot dispatch scheduled messages: messaging module unavailable"
            )
            return []

        results = []
        # Cap both the work and the accumulated result list per tick, even if a
        # DB adapter ignores the SQL LIMIT above.
        for scheduled in due_messages[: self.MAX_DISPATCH_PER_TICK]:
            scheduled_id = scheduled["id"]
            claim_stamp: Optional[int] = None
            try:
                # Claim before doing any external work: the conditional UPDATE
                # is what stops two workers (two nodes, or a restart) from
                # double-sending. ``_claim_due`` is the single-winner decision:
                # it covers both still-'pending' rows and retry-eligible failed
                # rows whose backoff has elapsed, and fails closed when the
                # driver cannot report a row count. The stamp written by the
                # claim is threaded into the completion writes below so a late
                # ack from an expired lease cannot overwrite a re-claimed row.
                claim_stamp = self._get_timestamp()
                claimed = self._claim_due(scheduled_id, claim_stamp=claim_stamp)
                if not claimed:
                    logger.debug(
                        f"Scheduled message {scheduled_id} claimed by another "
                        "node; skipping"
                    )
                    continue
                # SECURITY: the channel gate applied when this message was
                # SCHEDULED is captured authority, not live authority. The
                # messaging layer's only check is ``is_participant`` (server
                # membership), so a member who lost ``messages.send``, lost
                # view of the channel, or was timed out since scheduling would
                # still get the queued post delivered. Re-apply the same live
                # channel gate here, at execution time, and FAIL CLOSED: a
                # denial (or an unavailable checker) marks the row failed via
                # the handler below and never reaches ``send_message``.
                self._assert_channel_post_access(
                    scheduled["conversation_id"], scheduled["author_id"]
                )
                # SECURITY: the channel gate above re-checks membership, channel
                # view/send and timeout, but an account-level state transition
                # is not visible there. A suspended/locked or deletion-frozen
                # author must not get a queued post delivered after the fact;
                # re-check the live account state and fail closed through the
                # handler below.
                self._assert_author_active(scheduled["author_id"])

                # Build attachment data if present
                attachments = None
                if scheduled.get("attachments"):
                    import json as _json

                    if isinstance(scheduled["attachments"], str):
                        try:
                            attachments = _json.loads(scheduled["attachments"])
                        except (_json.JSONDecodeError, TypeError):
                            attachments = None
                    else:
                        attachments = scheduled["attachments"]

                # Send the actual message
                msg = messaging_module.send_message(
                    user_id=scheduled["author_id"],
                    conversation_id=scheduled["conversation_id"],
                    content=scheduled["content"],
                    attachments=attachments,
                )
                if msg is None:
                    # Contract violation: nothing to link, and silently
                    # treating it as sent would lose the message. Fail the
                    # claim so it retries with backoff instead of stranding
                    # the row in 'dispatching'.
                    raise RuntimeError("send_message returned no message")

                # Mark as dispatched. Resolve the claim even when the
                # transport returned no id: the content WAS accepted, and an
                # unresolved row is re-claimed after the lease and posted
                # again by a sibling node.
                message_id: Optional[int] = getattr(msg, "id", None)
                if message_id is None and isinstance(msg, dict):
                    message_id = msg.get("id")
                self.mark_dispatched(scheduled_id, message_id, claim_stamp=claim_stamp)

                results.append(
                    {
                        "scheduled_id": scheduled_id,
                        "message_id": message_id,
                        "status": "dispatched",
                    }
                )
                logger.info(
                    f"Dispatched scheduled message {scheduled_id} as message {message_id}"
                )

            except Exception as e:
                self.mark_failed(
                    scheduled_id,
                    str(e),
                    scheduled.get("attempts") or 0,
                    claim_stamp=claim_stamp,
                )
                results.append(
                    {
                        "scheduled_id": scheduled_id,
                        "message_id": None,
                        "status": "failed",
                        "error": str(e),
                    }
                )
                logger.error(
                    f"Failed to dispatch scheduled message {scheduled_id}: {e}"
                )

        return results

    def mark_failed(
        self,
        scheduled_id: SnowflakeID,
        error: str,
        attempts: Optional[int] = None,
        *,
        claim_stamp: Optional[int] = None,
    ) -> None:
        """Record a failed send and schedule a bounded exponential-backoff retry.

        A failure used to set ``status = 'failed'`` permanently, so a transient
        outage dropped the message forever. The row now carries an attempt
        count: each failure writes ``status = 'failed'`` (the last visible
        outcome) plus a ``next_retry_at`` backoff, and the due-scan re-queues it
        until ``MAX_DELIVERY_ATTEMPTS`` is exhausted. The attempts value comes
        from the row claimed by this worker, so no separate racy read is needed.

        When ``claim_stamp`` is given the write is a compare-and-swap on the
        ``updated_at`` this worker wrote at claim time. A worker that ran past
        its dispatch lease must not re-fail (and therefore re-queue) a row a
        sibling has already re-claimed and delivered.
        """
        now = self._get_timestamp()
        try:
            prior = int(attempts or 0)
        except (TypeError, ValueError):
            prior = 0
        next_attempts = prior + 1
        backoff = min(
            self.RETRY_BASE_DELAY_MS * (2 ** min(prior, 8)),
            self.RETRY_MAX_DELAY_MS,
        )
        next_retry_at = (
            None if next_attempts >= self.MAX_DELIVERY_ATTEMPTS else now + backoff
        )
        query = (
            "UPDATE msg_scheduled SET status = 'failed', attempts = ?, "
            "next_retry_at = ?, updated_at = ? WHERE id = ?"
        )
        params: list = [next_attempts, next_retry_at, now, scheduled_id]
        if claim_stamp is not None:
            query += " AND status = 'dispatching' AND updated_at = ?"
            params.append(claim_stamp)
        self._db.execute(query, tuple(params))
        logger.error(f"Scheduled message {scheduled_id} failed: {error}")


class ScheduledMessageDispatcher:
    """Idempotent in-process scheduler for due scheduled messages.

    The service used to document ``dispatch_due_messages`` as "called by a cron
    job" while no cron entry existed, so scheduled messages were never sent.
    This daemon-thread worker closes that gap. ``start()`` is idempotent, the
    interval is clamp-checked, cycles that fail back off before retrying, and
    ``<= 0`` disables the worker. It is wired in ``src/server/initializer.py``.
    """

    def __init__(self, db, config=None, messaging_module=None, participant_svc=None):
        self._db = db
        self._config = config or {}
        self._messaging_module = messaging_module
        self._participant_svc = participant_svc
        self._is_running = False
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _interval_seconds(self) -> Optional[int]:
        raw = self._config.get("dispatch_interval_seconds", 30)
        try:
            interval = int(raw)
        except (TypeError, ValueError):
            interval = 30
        if interval <= 0:
            return None
        return min(interval, 86400)

    def _max_backoff_seconds(self) -> int:
        raw = self._config.get("dispatch_error_backoff_seconds", 300)
        try:
            backoff = int(raw)
        except (TypeError, ValueError):
            backoff = 300
        return max(1, min(backoff, 3600))

    def start(self) -> bool:
        """Start the loop once; return True only when this call started it."""
        if self._is_running:
            return False
        if self._db is None:
            logger.info("Scheduled-message dispatcher skipped: no database")
            return False
        if self._interval_seconds() is None:
            logger.info("Scheduled-message dispatcher disabled (interval <= 0)")
            return False
        thread = self._thread
        if thread is not None and thread.is_alive():
            # A previous stop() timed out. Clearing the stop event for a new
            # thread would also un-cancel the old one, so refuse to start a
            # second writer instead.
            logger.warning(
                "Scheduled-message dispatcher previous worker is still draining; "
                "not starting another"
            )
            return False
        self._stop_event.clear()
        self._is_running = True
        self._thread = threading.Thread(
            target=self._run_forever, daemon=True, name="ScheduledMessageDispatcher"
        )
        self._thread.start()
        return True

    def run_once(self) -> Dict[str, int]:
        """Run one bounded dispatch cycle; returns counters for observability."""
        if self._stop_event.is_set():
            # Shutdown began: never start another dispatch batch.
            return {"processed": 0, "dispatched": 0, "failed": 0}
        service = ScheduledMessageService(self._db, self._participant_svc)
        results = service.dispatch_due_messages(self._messaging_module)
        return {
            "processed": len(results),
            "dispatched": sum(1 for r in results if r.get("status") == "dispatched"),
            "failed": sum(1 for r in results if r.get("status") == "failed"),
        }

    def _wait(self, delay: float) -> None:
        """Sleep in short steps so stop() is observed promptly."""
        slept = 0.0
        step = 1.0
        while not self._stop_event.is_set() and self._is_running and slept < delay:
            time.sleep(min(step, delay - slept))
            slept += step

    def _run_forever(self) -> None:
        interval = self._interval_seconds()
        if interval is None:  # start() guards this; defensive
            return
        max_backoff = self._max_backoff_seconds()
        # ``_is_running`` remains in the condition (it is the legacy flag
        # tests and embedders flip directly); stop() clears both.
        while not self._stop_event.is_set() and self._is_running:
            delay = interval
            try:
                stats = self.run_once()
                # Back off proportionally when sends are failing, clamped.
                if stats.get("failed"):
                    delay = min(max_backoff * min(stats["failed"], 4), max_backoff * 4)
            except Exception as exc:  # pragma: no cover - defensive
                logger.error(f"Scheduled-message dispatch cycle failed: {exc}")
                delay = max_backoff
            self._wait(delay)

    def stop(self, timeout: float = 5.0) -> bool:
        """Signal the loop and wait (bounded) for the worker thread to finish.

        Returns True when the worker is gone (never started, or joined). The
        loop checks the stop event before starting another dispatch cycle, so
        the current cycle is allowed to finish; one that outlives ``timeout``
        leaves the thread alive and returns False instead of pretending it
        drained.
        """
        self._stop_event.set()
        self._is_running = False
        thread = self._thread
        if thread is None:
            return True
        if threading.current_thread() is thread:
            logger.warning(
                "Scheduled-message dispatcher stop called from its own worker "
                "thread; not joining itself"
            )
            return False
        thread.join(timeout)
        if thread.is_alive():
            logger.warning(
                f"Scheduled-message dispatcher still running after {timeout:g}s; "
                "shutdown continues without a full drain"
            )
            return False
        self._thread = None
        return True
