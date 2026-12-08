"""
Scheduled events manager - Handles server scheduled events with RSVP.
"""

import time
import json
from typing import Optional, List, Dict, Any
from datetime import datetime, timezone

try:
    from dateutil.rrule import rrulestr
except ImportError:
    rrulestr = None

import utils.config as config
import utils.logger as logger
from src.utils.encryption import generate_snowflake_id

from ..models import (
    ScheduledEvent,
    EventRSVP,
    ScheduledEventType,
    ScheduledEventStatus,
    RSVPStatus,
    AuditLogAction,
)
from ..exceptions import (
    ServerNotFoundError,
    ScheduledEventNotFoundError,
    ScheduledEventError,
    InvalidEventTimeError,
    ChannelNotFoundError,
)


# One statement re-checks the per-server event capacity at the instant of the
# insert. The old flow ran a separate ``SELECT COUNT(*)`` quota check
# (``_count_active_events``) and only then issued a bare ``INSERT``; two
# concurrent creators could both read a below-cap count and both insert,
# pushing a server over ``max_events_per_server`` (a TOCTOU quota bypass).
# The guard subquery sees the table state *before* the new row exists, so
# exactly the callers that still fit get a row, and ``rowcount == 0`` is an
# authoritative "limit reached" signal. SQLite serialises this single statement
# with its write lock; PostgreSQL's READ COMMITTED snapshot would let two
# statements both pass, so create_event() additionally takes an advisory xact
# lock (see there).
_ATOMIC_EVENT_INSERT_SQL = """
INSERT INTO srv_scheduled_events
    (id, server_id, creator_id, name, description, event_type, channel_id,
     location, start_time, end_time, timezone, status, image_url, rrule,
     created_at, updated_at)
SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
WHERE (SELECT COUNT(*) FROM srv_scheduled_events
       WHERE server_id = ? AND status IN ('scheduled', 'active')) < ?
"""


class ScheduledEventManager:
    """Manages scheduled server events."""

    def __init__(
        self, db, server_manager, notifications_module=None, events_module=None
    ):
        """
        Initialize the scheduled event manager.

        Args:
            db: Database instance
            server_manager: ServerManager instance for permission checks
            notifications_module: Optional notifications module for reminders
            events_module: Optional events module for dispatching
        """
        self._db = db
        self._server_manager = server_manager
        self._notifications = notifications_module
        self._events = events_module
        self._config = self._load_config()

    def _load_config(self) -> Dict[str, Any]:
        """Load event configuration."""
        defaults = {
            "max_events_per_server": 100,
            "max_event_duration_hours": 168,
            "reminder_minutes": [60, 15],
            "max_recurring_instances": 50,
        }
        event_config = config.get("servers.events", {})
        return {**defaults, **event_config}

    def _get_timestamp(self) -> int:
        """Get current timestamp in milliseconds."""
        return int(time.time() * 1000)

    def _generate_id(self) -> int:
        """Generate a new Snowflake ID."""
        return generate_snowflake_id()

    def _count_active_events(self, server_id: int) -> int:
        """Count a server's non-terminal scheduled events, failing closed.

        ``max_events_per_server`` is a configured capacity bound, but it was
        loaded in :meth:`_load_config` and never applied: any actor with
        ``events.manage`` could insert unbounded event rows (and
        ``generate_recurring_instances`` multiplied that further). Only
        ``scheduled``/``active`` rows consume capacity so that completed and
        cancelled events do not permanently exhaust a server. A missing or
        malformed count denies creation rather than treating it as zero.
        """
        row = self._db.fetch_one(
            "SELECT COUNT(*) AS count FROM srv_scheduled_events "
            "WHERE server_id = ? AND status IN ('scheduled', 'active')",
            (server_id,),
        )
        if row is None:
            raise ScheduledEventError("Cannot verify scheduled event capacity")
        try:
            value = row["count"] if isinstance(row, dict) else row[0]
            return int(value)
        except (KeyError, TypeError, ValueError, IndexError):
            raise ScheduledEventError("Cannot verify scheduled event capacity")

    def create_event(
        self,
        user_id: int,
        server_id: int,
        name: str,
        start_time: int,
        event_type: ScheduledEventType = ScheduledEventType.VOICE,
        description: Optional[str] = None,
        channel_id: Optional[int] = None,
        location: Optional[str] = None,
        end_time: Optional[int] = None,
        timezone_str: str = "UTC",
        image_url: Optional[str] = None,
        rrule: Optional[str] = None,
    ) -> ScheduledEvent:
        """Create a new scheduled event."""
        server = self._server_manager.get_server(server_id, user_id)
        if not server:
            raise ServerNotFoundError("Server not found")

        self._server_manager.require_permission(user_id, server_id, "events.manage")

        # Enforce the configured per-server capacity before any write. Without
        # this, ``max_events_per_server`` was dead config and callers could
        # grow the event table without bound.
        max_events = int(self._config.get("max_events_per_server", 100))
        if self._count_active_events(server_id) >= max_events:
            raise ScheduledEventError(
                f"Maximum {max_events} scheduled events per server"
            )

        name = name.strip()
        if not name:
            raise ScheduledEventError("Event name cannot be empty")
        if len(name) > 100:
            raise ScheduledEventError("Event name cannot exceed 100 characters")

        now = self._get_timestamp()
        if start_time < now:
            raise InvalidEventTimeError(
                "Event start time must be in the future", start_time
            )

        if end_time and end_time <= start_time:
            raise InvalidEventTimeError(
                "Event end time must be after start time", start_time, end_time
            )

        max_duration = self._config.get("max_event_duration_hours", 168) * 3600 * 1000
        if end_time and (end_time - start_time) > max_duration:
            raise InvalidEventTimeError("Event duration exceeds maximum allowed")

        if event_type == ScheduledEventType.EXTERNAL:
            if not location:
                raise ScheduledEventError("External events require a location")
            channel_id = None
        else:
            if not channel_id:
                raise ScheduledEventError("Voice/Stage events require a channel")
            channel = self._server_manager.get_channel(channel_id, user_id)
            if not channel or channel.server_id != server_id:
                raise ChannelNotFoundError("Channel not found in this server")
            location = None

        if rrule:
            if rrulestr is None:
                raise ScheduledEventError("Recurring events require python-dateutil")
            try:
                rrulestr(rrule)
            except Exception:
                raise ScheduledEventError("Invalid RRULE format")

        event_id = self._generate_id()

        # The _count_active_events() check above is advisory fast-fail only:
        # two concurrent creators can both read a below-cap count. The
        # authoritative guard is the atomic INSERT below, which re-checks
        # capacity at the instant of the write.
        #
        # PostgreSQL READ COMMITTED would let two concurrent guarded INSERTs
        # both see a stale count. Serialise per server with an advisory xact
        # lock. Namespace 140 stays clear of the invite (1/2), emoji (100/101),
        # sticker (102), soundboard (120), webhook (130) and role (141) quota
        # locks; masking to 30 bits keeps the second key in signed int4 range.
        is_postgres = getattr(self._db, "type", "") == "postgres"
        if is_postgres:
            self._db.begin_transaction()
            try:
                self._db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (140, int(server_id) & 0x3FFFFFFF),
                )
            except Exception:
                self._db.rollback()
                raise
        try:
            if not is_postgres:
                self._db.begin_transaction()

            cursor = self._db.execute(
                _ATOMIC_EVENT_INSERT_SQL,
                (
                    event_id,
                    server_id,
                    user_id,
                    name,
                    description,
                    event_type.value,
                    channel_id,
                    location,
                    start_time,
                    end_time,
                    timezone_str,
                    ScheduledEventStatus.SCHEDULED.value,
                    image_url,
                    rrule,
                    now,
                    now,
                    server_id,
                    max_events,
                ),
            )
            # rowcount 0 means the count guard found the server already at (or
            # over) its cap at insert time -- a concurrent creator lost the
            # race. Roll back and surface the same quota error the advisory
            # check would have raised.
            if getattr(cursor, "rowcount", 0) == 0:
                raise ScheduledEventError(
                    f"Maximum {max_events} scheduled events per server"
                )
            # The audit row is part of the same state transition as the event.
            # Database.execute() auto-commits outside an explicit transaction,
            # so writing the audit after commit() left a scheduled event with
            # no trail whenever the audit INSERT failed. Keep both writes in
            # this transaction so a failed audit rolls the event back too.
            self._log_audit(
                server_id, user_id, AuditLogAction.EVENT_CREATE, "event", event_id
            )
            self._db.commit()
        except Exception:
            self._db.rollback()
            raise

        logger.debug(f"Created scheduled event {event_id} in server {server_id}")

        result = self.get_event(event_id, user_id)
        assert result is not None  # Should exist since we just created it
        return result

    def get_event(self, event_id: int, user_id: int) -> Optional[ScheduledEvent]:
        """Get a scheduled event by ID."""
        row = self._db.fetch_one(
            "SELECT * FROM srv_scheduled_events WHERE id = ?",
            (event_id,),
        )
        if not row:
            return None

        if self._server_manager.get_member(row["server_id"], user_id) is None:
            return None

        return self._row_to_event(row)

    def get_events(
        self,
        user_id: int,
        server_id: int,
        status: Optional[ScheduledEventStatus] = None,
        limit: int = 50,
    ) -> List[ScheduledEvent]:
        """Get scheduled events for a server."""
        if self._server_manager.get_member(server_id, user_id) is None:
            raise ServerNotFoundError("Server not found")

        query = "SELECT * FROM srv_scheduled_events WHERE server_id = ?"
        params: list[int | str] = [server_id]

        if status:
            query += " AND status = ?"
            params.append(status.value)

        query += " ORDER BY start_time ASC LIMIT ?"
        # Clamp from below too: SQLite treats LIMIT -1 as *unlimited*, so a
        # negative limit would bypass the page cap and dump the whole table.
        params.append(max(0, min(limit, 100)))

        rows = self._db.fetch_all(query, tuple(params))
        return [self._row_to_event(row) for row in rows]

    def update_event(
        self,
        user_id: int,
        event_id: int,
        name: Optional[str] = None,
        description: Optional[str] = None,
        start_time: Optional[int] = None,
        end_time: Optional[int] = None,
        channel_id: Optional[int] = None,
        location: Optional[str] = None,
        image_url: Optional[str] = None,
        status: Optional[ScheduledEventStatus] = None,
    ) -> ScheduledEvent:
        """Update a scheduled event."""
        event = self.get_event(event_id, user_id)
        if not event:
            raise ScheduledEventNotFoundError("Event not found")

        self._server_manager.require_permission(
            user_id, event.server_id, "events.manage"
        )

        if event.status in (
            ScheduledEventStatus.COMPLETED,
            ScheduledEventStatus.CANCELLED,
        ):
            raise ScheduledEventError("Cannot update completed or cancelled events")

        updates = []
        params = []
        changes = {}

        if name is not None:
            name = name.strip()
            if not name:
                raise ScheduledEventError("Event name cannot be empty")
            updates.append("name = ?")
            params.append(name)
            changes["name"] = {"old": event.name, "new": name}

        if description is not None:
            updates.append("description = ?")
            params.append(description)
            changes["description"] = {"old": event.description, "new": description}

        if start_time is not None:
            now = self._get_timestamp()
            if start_time < now:
                raise InvalidEventTimeError("Event start time must be in the future")
            updates.append("start_time = ?")
            params.append(start_time)
            changes["start_time"] = {"old": event.start_time, "new": start_time}

        if end_time is not None:
            effective_start = start_time if start_time else event.start_time
            if end_time <= effective_start:
                raise InvalidEventTimeError("Event end time must be after start time")
            updates.append("end_time = ?")
            params.append(end_time)
            changes["end_time"] = {"old": event.end_time, "new": end_time}

        if channel_id is not None and event.event_type != ScheduledEventType.EXTERNAL:
            channel = self._server_manager.get_channel(channel_id, user_id)
            if not channel or channel.server_id != event.server_id:
                raise ChannelNotFoundError("Channel not found")
            updates.append("channel_id = ?")
            params.append(channel_id)
            changes["channel_id"] = {"old": event.channel_id, "new": channel_id}

        if location is not None and event.event_type == ScheduledEventType.EXTERNAL:
            updates.append("location = ?")
            params.append(location)
            changes["location"] = {"old": event.location, "new": location}

        if image_url is not None:
            updates.append("image_url = ?")
            params.append(image_url)

        if status is not None:
            updates.append("status = ?")
            params.append(status.value)
            changes["status"] = {"old": event.status.value, "new": status.value}

        if updates:
            # Only these columns are ever appended to ``updates`` above, so
            # the allow-list stays in sync with the builder by construction.
            allowed_columns = {
                "name",
                "description",
                "start_time",
                "end_time",
                "channel_id",
                "location",
                "image_url",
                "status",
            }
            # Single atomic UPDATE: one statement assigns every changed
            # column plus updated_at, so a mid-update failure cannot leave a
            # half-written row and the write costs one round trip instead of
            # one per column. Column names come only from the allow-list
            # (values stay parameterized) and the SET clause is joined, so
            # the static SQL-guard audit keeps passing.
            set_columns = []
            set_params = []
            for update, value in zip(updates, params):
                col_name = update.split(" = ")[0]
                if col_name not in allowed_columns:
                    raise ValueError(f"Invalid column name: {col_name}")
                set_columns.append(col_name)
                set_params.append(value)
            now = self._get_timestamp()
            set_columns.append("updated_at")
            set_params.append(now)
            set_clause = ", ".join(f"{col} = ?" for col in set_columns)
            query = "UPDATE srv_scheduled_events SET " + set_clause + " WHERE id = ?"

            # SECURITY: the ``events.manage`` verdict above was computed BEFORE
            # any transaction/lock. Role/permission changes (``update_role``)
            # take advisory namespaces 142/143, which are NOT shared with the
            # create-event quota namespace 140, so a revocation can land in the
            # check->write gap and still let a de-authorized actor rewrite a
            # scheduled event. Hold the per-server 142 guard already used by
            # ``delete_event`` across an authoritative re-check and the write,
            # and fail closed on a revoked grant.
            is_postgres = getattr(self._db, "type", "") == "postgres"
            if is_postgres:
                self._db.begin_transaction()
                try:
                    self._db.execute(
                        "SELECT pg_advisory_xact_lock(?, ?)",
                        (142, int(event.server_id) & 0x3FFFFFFF),
                    )
                except Exception:
                    self._db.rollback()
                    raise
            try:
                if not is_postgres:
                    self._db.begin_transaction()
                self._server_manager.require_permission(
                    user_id, event.server_id, "events.manage"
                )
                self._db.execute(query, (*set_params, event_id))
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise

            self._log_audit(
                event.server_id,
                user_id,
                AuditLogAction.EVENT_UPDATE,
                "event",
                event_id,
                changes,
            )

        result = self.get_event(event_id, user_id)
        assert result is not None  # Should exist since we just updated it
        return result

    def delete_event(self, user_id: int, event_id: int) -> bool:
        """Delete a scheduled event."""
        event = self.get_event(event_id, user_id)
        if not event:
            raise ScheduledEventNotFoundError("Event not found")

        # Original gate, kept intact: fail fast on every backend before doing
        # any transaction work.
        self._server_manager.require_permission(
            user_id, event.server_id, "events.manage"
        )

        # This gate resolves role JSON + the owner shortcut + channel overrides,
        # so it cannot be re-asserted with a WHERE predicate on the DELETE the
        # way the creator/owner guards are. Re-run it under a per-server advisory
        # lock and hold that lock through both deletes, closing the window in
        # which a concurrent role/permission change could land between the
        # authoritative check and the write.
        #
        # SQLite serialises the write with its own write lock; PostgreSQL READ
        # COMMITTED needs the advisory lock. Namespace 142 is reserved for the
        # scheduled-event *permission* guard: it stays clear of the
        # create_event quota namespace 140 and the role quota namespace 141.
        # Masking to 30 bits keeps the second key in signed int4 range.
        is_postgres = getattr(self._db, "type", "") == "postgres"
        if is_postgres:
            self._db.begin_transaction()
            try:
                self._db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (142, int(event.server_id) & 0x3FFFFFFF),
                )
            except Exception:
                self._db.rollback()
                raise
        try:
            if not is_postgres:
                self._db.begin_transaction()

            # Authoritative re-check under the lock.
            self._server_manager.require_permission(
                user_id, event.server_id, "events.manage"
            )

            self._db.execute(
                "DELETE FROM srv_event_rsvps WHERE event_id = ?", (event_id,)
            )
            cursor = self._db.execute(
                "DELETE FROM srv_scheduled_events WHERE id = ?", (event_id,)
            )
            # Fail closed if the event was removed concurrently: a lost race
            # must not be reported as a successful delete.
            if getattr(cursor, "rowcount", 0) == 0:
                raise ScheduledEventNotFoundError(
                    "Event changed concurrently; refusing to delete"
                )
            self._db.commit()
        except Exception:
            self._db.rollback()
            raise

        self._log_audit(
            event.server_id, user_id, AuditLogAction.EVENT_DELETE, "event", event_id
        )
        return True

    def rsvp_event(
        self,
        user_id: int,
        event_id: int,
        status: RSVPStatus,
    ) -> EventRSVP:
        """RSVP to an event."""
        event = self.get_event(event_id, user_id)
        if not event:
            raise ScheduledEventNotFoundError("Event not found")

        if event.status != ScheduledEventStatus.SCHEDULED:
            raise ScheduledEventError("Cannot RSVP to non-scheduled events")

        now = self._get_timestamp()
        existing = self._db.fetch_one(
            "SELECT * FROM srv_event_rsvps WHERE event_id = ? AND user_id = ?",
            (event_id, user_id),
        )

        if existing:
            old_status = existing["status"]
            self._db.execute(
                "UPDATE srv_event_rsvps SET status = ?, updated_at = ? WHERE id = ?",
                (status.value, now, existing["id"]),
            )
            rsvp_id = existing["id"]

            if old_status != status.value:
                self._update_rsvp_counts(event_id, old_status, status.value)
        else:
            rsvp_id = self._generate_id()
            self._db.execute(
                """INSERT INTO srv_event_rsvps (id, event_id, user_id, status, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (rsvp_id, event_id, user_id, status.value, now, now),
            )
            self._update_rsvp_counts(event_id, None, status.value)

        result = self.get_rsvp(event_id, user_id)
        assert result is not None  # Should exist since we just created/updated it
        return result

    def remove_rsvp(self, user_id: int, event_id: int) -> bool:
        """Remove RSVP from an event."""
        existing = self._db.fetch_one(
            "SELECT * FROM srv_event_rsvps WHERE event_id = ? AND user_id = ?",
            (event_id, user_id),
        )
        if not existing:
            return True

        self._db.execute(
            "DELETE FROM srv_event_rsvps WHERE event_id = ? AND user_id = ?",
            (event_id, user_id),
        )
        self._update_rsvp_counts(event_id, existing["status"], None)
        return True

    def get_rsvp(self, event_id: int, user_id: int) -> Optional[EventRSVP]:
        """Get a user's RSVP for an event."""
        row = self._db.fetch_one(
            "SELECT * FROM srv_event_rsvps WHERE event_id = ? AND user_id = ?",
            (event_id, user_id),
        )
        if not row:
            return None
        return self._row_to_rsvp(row)

    def get_event_rsvps(
        self,
        user_id: int,
        event_id: int,
        status: Optional[RSVPStatus] = None,
        limit: int = 100,
    ) -> List[EventRSVP]:
        """Get RSVPs for an event."""
        event = self.get_event(event_id, user_id)
        if not event:
            raise ScheduledEventNotFoundError("Event not found")

        query = "SELECT * FROM srv_event_rsvps WHERE event_id = ?"
        params: list[int | str] = [event_id]

        if status:
            query += " AND status = ?"
            params.append(status.value)

        query += " ORDER BY created_at ASC LIMIT ?"
        # Clamp from below too: SQLite treats LIMIT -1 as *unlimited*, so a
        # negative limit would bypass the page cap and dump the whole table.
        params.append(max(0, min(limit, 1000)))

        rows = self._db.fetch_all(query, tuple(params))
        return [self._row_to_rsvp(row) for row in rows]

    def _update_rsvp_counts(
        self, event_id: int, old_status: Optional[str], new_status: Optional[str]
    ) -> None:
        """Update RSVP counts on the event."""
        updates = []
        if old_status == RSVPStatus.INTERESTED.value:
            updates.append("interested_count = interested_count - 1")
        elif old_status == RSVPStatus.GOING.value:
            updates.append("going_count = going_count - 1")

        if new_status == RSVPStatus.INTERESTED.value:
            updates.append("interested_count = interested_count + 1")
        elif new_status == RSVPStatus.GOING.value:
            updates.append("going_count = going_count + 1")

        if updates:
            # One atomic statement: the decrement and the increment land
            # together, so a failure between them cannot skew the counts.
            set_clause = ", ".join(updates)
            query = "UPDATE srv_scheduled_events SET " + set_clause + " WHERE id = ?"
            self._db.execute(query, (event_id,))

    def generate_recurring_instances(
        self, event_id: int, user_id: int, count: int = 10
    ) -> List[ScheduledEvent]:
        """Generate instances of a recurring event."""
        event = self.get_event(event_id, user_id)
        if not event:
            raise ScheduledEventNotFoundError("Event not found")

        if not event.rrule:
            raise ScheduledEventError("Event is not recurring")

        self._server_manager.require_permission(
            user_id, event.server_id, "events.manage"
        )

        max_instances = self._config.get("max_recurring_instances", 50)
        count = min(count, max_instances)
        # Generated instances are scheduled events too; cap them by the
        # remaining per-server capacity so the recurrence path cannot bypass
        # the same bound enforced by create_event.
        max_events = int(self._config.get("max_events_per_server", 100))
        remaining = max_events - self._count_active_events(event.server_id)
        count = max(0, min(count, remaining))

        if rrulestr is None:
            raise ScheduledEventError("Recurring events require python-dateutil")

        try:
            rule = rrulestr(
                event.rrule,
                dtstart=datetime.fromtimestamp(
                    event.start_time / 1000, tz=timezone.utc
                ),
            )
        except Exception:
            raise ScheduledEventError("Invalid RRULE format")

        duration = (event.end_time - event.start_time) if event.end_time else 3600000

        # All instances of one fan-out share a single request timestamp:
        # created_at/updated_at are bookkeeping fields, not security state,
        # so re-reading the clock per row only scaled syscall cost.
        now = self._get_timestamp()

        instance_ids: List[int] = []
        # PERF: every fan-out INSERT used to autocommit on its own (SQLite runs
        # with isolation_level=None), so generating the maximum 50 instances
        # paid 50 fsync/commit boundaries for one logical operation. Hold the
        # whole fan-out in ONE transaction: either every capped instance is
        # created or none is, instead of a mid-loop failure leaving a partial
        # recurrence behind. DB doubles without transaction control keep the
        # legacy autocommit path.
        supports_txn = all(
            hasattr(self._db, method)
            for method in ("begin_transaction", "commit", "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            for i, dt in enumerate(rule):
                if i == 0:
                    continue
                if len(instance_ids) >= count:
                    break

                start_ms = int(dt.timestamp() * 1000)
                end_ms = start_ms + duration

                instance_id = self._generate_id()

                self._db.execute(
                    """INSERT INTO srv_scheduled_events 
                       (id, server_id, creator_id, name, description, event_type, channel_id,
                        location, start_time, end_time, timezone, status, image_url, 
                        parent_event_id, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        instance_id,
                        event.server_id,
                        event.creator_id,
                        event.name,
                        event.description,
                        event.event_type.value,
                        event.channel_id,
                        event.location,
                        start_ms,
                        end_ms,
                        event.timezone,
                        ScheduledEventStatus.SCHEDULED.value,
                        event.image_url,
                        event_id,
                        now,
                        now,
                    ),
                )
                instance_ids.append(instance_id)
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn:
                self._db.rollback()
            raise

        # Bounded batch read: the old loop called get_event() once per inserted
        # instance (a SELECT plus a member lookup), so the read count grew
        # linearly with ``count``.  Every generated row shares the parent's
        # server/creator and the same requesting user, so the membership gate
        # is identical for all of them: one SELECT and one membership check
        # are enough.  Rows are mapped back by id to keep rrule order.
        instances: List[ScheduledEvent] = []
        if instance_ids:
            placeholders = ", ".join("?" for _ in instance_ids)
            rows = (
                self._db.fetch_all(
                    "SELECT * FROM srv_scheduled_events WHERE id IN ("
                    + placeholders
                    + ")",
                    tuple(instance_ids),
                )
                or []
            )
            by_id = {row["id"]: row for row in rows}
            if self._server_manager.get_member(event.server_id, user_id) is not None:
                for instance_id in instance_ids:
                    row = by_id.get(instance_id)
                    if row is not None:
                        instances.append(self._row_to_event(row))

        return instances

    def _log_audit(
        self,
        server_id: int,
        user_id: int,
        action: AuditLogAction,
        target_type: Optional[str] = None,
        target_id: Optional[int] = None,
        changes: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Log an audit entry."""
        entry_id = self._generate_id()
        now = self._get_timestamp()

        changes_json = json.dumps(changes) if changes else None
        changes_encrypted = None
        if changes_json:
            try:
                from src.utils.encryption import encrypt_data

                changes_encrypted = encrypt_data(
                    changes_json, context=f"audit:{entry_id}"
                )
            except Exception as e:
                logger.debug(f"Failed to encrypt audit log changes for {entry_id}: {e}")

        self._db.execute(
            """INSERT INTO srv_audit_log
               (id, server_id, user_id, action, target_type, target_id, changes, changes_encrypted, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                entry_id,
                server_id,
                user_id,
                action.value,
                target_type,
                target_id,
                changes_json,
                changes_encrypted,
                now,
            ),
        )

    def _row_to_event(self, row: Dict[str, Any]) -> ScheduledEvent:
        """Convert database row to ScheduledEvent model."""
        return ScheduledEvent(
            id=row["id"],
            server_id=row["server_id"],
            creator_id=row["creator_id"],
            name=row["name"],
            description=row["description"],
            event_type=ScheduledEventType(row["event_type"]),
            channel_id=row["channel_id"],
            location=row["location"],
            start_time=row["start_time"],
            end_time=row["end_time"],
            timezone=row["timezone"],
            status=ScheduledEventStatus(row["status"]),
            image_url=row["image_url"],
            interested_count=row["interested_count"],
            going_count=row["going_count"],
            rrule=row["rrule"],
            parent_event_id=row["parent_event_id"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def _row_to_rsvp(self, row: Dict[str, Any]) -> EventRSVP:
        """Convert database row to EventRSVP model."""
        return EventRSVP(
            id=row["id"],
            event_id=row["event_id"],
            user_id=row["user_id"],
            status=RSVPStatus(row["status"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )
