"""
User bookmarks service - Business logic for per-user message bookmarks.

Allows users to bookmark/pin messages for their own reference,
independently of server/channel pins.
"""

import time
import zlib
from typing import Optional, List, Dict, Any

import utils.logger as logger
from src.utils.encryption import generate_snowflake_id

# Dedicated PostgreSQL advisory-lock namespace for per-user quota enforcement.
# A fresh namespace (distinct from the migration lock's 12345 and any other key
# in the tree) means quota locks can never block or be confused with unrelated
# advisory-lock holders.
_BOOKMARK_QUOTA_LOCK_NAMESPACE = 0x424F4B4D  # 'BOKM'

_INT4_MAX = 0x7FFFFFFF
_INT4_SPAN = 1 << 32
# Bind lists well below SQLite's 999-variable ceiling; the page cap is 200,
# but the bulk resolver is also reachable from direct service callers.
_BOOKMARK_CHANNEL_BINDING_CHUNK = 500
# Same ceiling for the viewer-scoped ``messages.read`` verdict batch below.
_BOOKMARK_READ_VERDICT_CHUNK = 500


def _as_signed_int4(value: int) -> int:
    """Reinterpret an unsigned 32-bit hash as PostgreSQL's signed ``int4``.

    ``pg_advisory_xact_lock(int4, int4)`` only accepts -2**31..2**31-1, while
    ``zlib.crc32`` returns 0..2**32-1. Passing the raw value raises ``value
    "2895358464" is out of range for type integer`` -- a 500 on bookmark
    creation for roughly half of all user ids, depending only on the hash.
    Folding the same 32 bits into the signed range is a bijection, so two
    distinct crc values never start colliding, and it is deterministic across
    processes and restarts (the lock must be the same key on every worker).
    """
    return value - _INT4_SPAN if value > _INT4_MAX else value


class BookmarkService:
    """Service for managing per-user message bookmarks."""

    MAX_BOOKMARKS_PER_USER = 200
    # Enforce the same ceiling on reads as on writes: a single listing must
    # never be able to dump more rows than a user is allowed to create. Each
    # row triggers a per-message enrichment query and the read-gate fan-outs
    # are bounded per page, but the serialized response still grows with the
    # row count.
    MAX_LIST_LIMIT = 200
    MAX_LABEL_LENGTH = 100

    def __init__(self, db, messaging_module=None):
        self._db = db
        self._messaging = messaging_module

    def _get_timestamp(self) -> int:
        return int(time.time() * 1000)

    def _generate_id(self) -> int:
        return generate_snowflake_id()

    @staticmethod
    def _quota_lock_key(user_id: int) -> tuple:
        """Two-int PostgreSQL advisory key: (fresh namespace, hashed user id).

        The 32-bit CRC keeps the key inside pg_advisory_xact_lock(int4, int4)'s
        two-argument keyspace, reinterpreted as a signed int4 because the
        two-int signature rejects the unsigned half of the crc32 range. A
        collision between two user ids would only cause harmless extra
        serialization, never a quota bypass.
        """
        return (
            _BOOKMARK_QUOTA_LOCK_NAMESPACE,
            _as_signed_int4(zlib.crc32(str(user_id).encode("utf-8"))),
        )

    def _insert_within_quota(self, sql: str, params: tuple, user_id: int) -> int:
        """Run a self-guarding INSERT and return the number of rows it wrote.

        ``sql`` is an ``INSERT ... SELECT ... WHERE (SELECT COUNT(*)) < cap``
        statement, so the database re-checks the cap atomically with the write.

        SQLite serializes writers, making that single statement sufficient.
        PostgreSQL ``READ COMMITTED`` instead gives each statement a fresh
        snapshot, so two concurrent creates could both observe ``count < cap``
        before either commits. There we take a transaction-scoped advisory lock
        keyed by the user before the guarded INSERT: the second caller blocks
        until the first commits and then sees the new count. The lock is
        released by the commit below (or by rollback on error).
        """
        if getattr(self._db, "type", None) == "postgres":
            self._db.begin_transaction()
            try:
                self._db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)", self._quota_lock_key(user_id)
                )
                cursor = self._db.execute(sql, params)
                rowcount = getattr(cursor, "rowcount", 0)
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
            return rowcount
        cursor = self._db.execute(sql, params)
        return getattr(cursor, "rowcount", 0)

    def _channel_owns_conversation(self, channel_id: int, conversation_id: int) -> bool:
        """Return True when ``channel_id`` is a channel backed by ``conversation_id``.

        Server-channel messages are addressed by their *channel* id on the
        client (that is the only id the UI holds) while ``msg_messages``
        stores the channel's separate ``conversation_id``. Both forms are
        accepted, but only for an id that actually maps to where the message
        lives, so this cannot be used to cross conversations.
        """
        try:
            row = self._db.fetch_one(
                "SELECT 1 FROM srv_channels WHERE id = ? AND conversation_id = ?",
                (channel_id, conversation_id),
            )
        except Exception:
            return False
        return row is not None

    def _ensure_bookmark_access(
        self, user_id: int, message_id: int, conversation_id: int
    ) -> None:
        """Validate message existence, conversation match, and membership.

        ``conversation_id`` may be either the message's real conversation id
        (DM, group) or, for server-channel messages, the channel id that
        fronts that conversation.

        Raises ``ValueError`` when the message does not exist (or lives in a
        different conversation than claimed) and ``PermissionError`` when the
        user is not a participant of the target conversation or cannot view it.

        Participation alone is NOT a view grant for server channels (every
        server member is a participant), so creating a bookmark also requires
        the backing channel's live ``messages.read`` grant -- the same gate the
        listing path enforces. Without it a member denied view by a channel
        override could still create bookmarks on private-channel messages.

        NOTE (M8 oracle contract): callers MUST map both exception types to
        the same HTTP 404 ``{"error": {"code": 404, "message":
        "Message not found"}}`` response. This mirrors the message-GET route
        (``messages_crud/retrieve.py``), which returns 404 — not 403 — when
        ``messaging.get_message`` yields nothing for a non-participant, so
        probing arbitrary message IDs cannot distinguish "nonexistent" from
        "no access". Never surface ``str(e)`` to the client.
        """
        msg_row = self._db.fetch_one(
            "SELECT conversation_id FROM msg_messages WHERE id = ? AND deleted = 0",
            (message_id,),
        )
        if not msg_row:
            raise ValueError("Message not found")
        message_conversation_id = int(
            msg_row["conversation_id"] if isinstance(msg_row, dict) else msg_row[0]
        )
        claimed_id = int(conversation_id)
        if (
            claimed_id != message_conversation_id
            and not self._channel_owns_conversation(claimed_id, message_conversation_id)
        ):
            raise PermissionError("Message is not in the specified conversation")

        # Authorize against the conversation the message really lives in, not
        # the claimed id, so a channel-id target cannot widen the check.
        participant_svc = (
            getattr(self._messaging, "_participant_svc", None)
            if self._messaging
            else None
        )
        if participant_svc is not None:
            allowed = participant_svc.is_participant(message_conversation_id, user_id)
        else:
            # Fallback when the messaging module is unavailable: direct
            # participant-table probe so the check can never fail open.
            row = self._db.fetch_one(
                "SELECT 1 FROM msg_participants WHERE conversation_id = ? "
                "AND user_id = ?",
                (message_conversation_id, user_id),
            )
            allowed = row is not None
        if not allowed:
            raise PermissionError("Not a participant in this conversation")

        # A participant is not necessarily a VIEWER: for server channels
        # participation is granted to every member of the parent server,
        # independent of channels.view / messages.read. Enforce the live read
        # grant on the message's REAL conversation (never the caller-supplied
        # alias) before allowing a bookmark to be created. The helper fails
        # closed when the channel or its permission cannot be resolved, so an
        # unproven channel can never be written to.
        if not self._conversation_read_allowed(user_id, message_conversation_id):
            raise PermissionError("No read access to this conversation")

    def _is_viewable_by(self, user_id: int, message_id: int) -> bool:
        """Return True iff ``user_id`` can currently view ``message_id``.

        Reuses the same view gate as the message retrieval path: when the
        messaging module is available, ``get_message`` already returns None
        for non-participants and missing/deleted rows; otherwise falls back
        to a direct participant-table probe (fail closed) so the check can
        never fail open.
        """
        if self._messaging is not None:
            get_message = getattr(self._messaging, "get_message", None)
            if callable(get_message):
                try:
                    return get_message(user_id, message_id) is not None
                except Exception:
                    return False
        try:
            msg_row = self._db.fetch_one(
                "SELECT conversation_id FROM msg_messages WHERE id = ? AND deleted = 0",
                (message_id,),
            )
        except Exception:
            return False
        if not msg_row:
            return False
        conv_id = (
            msg_row["conversation_id"] if isinstance(msg_row, dict) else msg_row[0]
        )
        participant_svc = (
            getattr(self._messaging, "_participant_svc", None)
            if self._messaging
            else None
        )
        try:
            if participant_svc is not None:
                return bool(participant_svc.is_participant(int(conv_id), user_id))
            row = self._db.fetch_one(
                "SELECT 1 FROM msg_participants WHERE conversation_id = ? "
                "AND user_id = ?",
                (int(conv_id), user_id),
            )
            return row is not None
        except Exception:
            return False

    def _conversation_read_allowed(self, user_id: int, conversation_id: int) -> bool:
        """Whether messages in the server channel behind ``conversation_id`` may be read.

        ``is_participant`` grants every member of a server participation in all
        of its channel conversations, so it is NOT a read boundary. The normal
        channel message listing path additionally requires the per-channel
        ``messages.read`` grant; bookmark listing must do the same or a member
        denied read by a role/channel override can read bookmarked message
        content from a private channel. Resolve the backing channel
        membership-agnostically (both the channel-id and conversation-id forms
        are accepted on this API) and require a live read grant. A genuine
        DM/group has no backing channel and needs no extra gate. Fails closed
        whenever the channel or its permission cannot be resolved.
        """
        try:
            import src.api as api

            servers = api.get_servers()
        except Exception:
            return False
        if servers is None:
            # The backing-channel lookup cannot be evaluated without the
            # servers module. A private-channel alias can exist in the DB
            # independently of that module, so skipping the gate here would let
            # a member denied ``messages.read`` see bookmarked channel content.
            # Deny instead (the unwired-dependency invariant in
            # src/tests/api/test_unwired_dependency_fails_closed.py).
            return False
        if getattr(servers, "_setup_complete", True) is False:
            # Present but uninitialized: no server-channel store exists in
            # this runtime, so a DM/group is the only possible conversation.
            return True  # no server store: only DM/group conversations exist

        channel_id = None
        server_id = None
        channel_exists = getattr(servers, "channel_exists", None)
        if callable(channel_exists):
            try:
                if channel_exists(conversation_id):
                    channel_id = conversation_id
            except Exception:
                return False
        if channel_id is None:
            reverse = getattr(servers, "get_channel_by_conversation", None)
            if callable(reverse):
                try:
                    info = reverse(conversation_id)
                except Exception:
                    return False
                if isinstance(info, dict):
                    channel_id = info.get("id")
                    server_id = info.get("server_id")
        if channel_id is None:
            return True  # genuine DM/group conversation

        if server_id is None:
            get_channel = getattr(servers, "get_channel", None)
            if not callable(get_channel):
                return False
            try:
                channel = get_channel(channel_id, user_id)
            except Exception:
                return False
            if channel is None:
                return False
            server_id = (
                channel.get("server_id")
                if isinstance(channel, dict)
                else getattr(channel, "server_id", None)
            )
        if not server_id:
            return False

        has_permission = getattr(servers, "has_permission", None)
        if not callable(has_permission):
            return False
        try:
            return bool(has_permission(user_id, server_id, "messages.read", channel_id))
        except Exception:
            return False

    @staticmethod
    def _strict_conversation_key(raw: Any) -> Optional[int]:
        """Normalize a stored ``conversation_id`` to a snowflake, or ``None``.

        Only a strict integer (or its decimal string form) may be used to look
        up a read verdict: ``True``/``False`` are ints, and an arbitrary string
        is not a conversation id. A value that cannot be normalized never
        reaches the permission store and never wins a verdict.
        """
        if isinstance(raw, bool):
            return None
        if isinstance(raw, int):
            return raw
        if isinstance(raw, str):
            text = raw.strip()
            if text.isdigit():
                try:
                    return int(text)
                except (TypeError, ValueError):
                    return None
        return None

    @staticmethod
    def _bulk_conversation_channel_bindings(servers, conversation_ids):
        """Resolve the page's viewer-independent ``srv_channels`` bindings in bulk.

        ``_conversation_read_allowed`` used to pay a ``channel_exists`` SELECT
        plus a ``get_channel_by_conversation`` SELECT for every distinct
        conversation on the page. Both are plain SQL reads of ``srv_channels``
        with no viewer state, so one bounded ``IN`` query per chunk proves the
        same binding for the whole page.

        ``None`` is returned when the bulk read cannot be trusted (unwired or
        uninitialised store, missing APIs, malformed rows, transient failure),
        so the caller keeps the original fail-closed per-row resolver. On
        success the map covers every requested strict-int conversation id with
        ``None`` (no backing channel: genuine DM/group), ``False`` (a backing
        row that cannot be proven: fail closed) or ``(channel_id, server_id)``.
        An id that is itself a channel id is bound to that channel directly:
        ``_conversation_read_allowed`` probes ``channel_exists`` before the
        conversation link, and server-channel bookmarks are stored under the
        client-facing channel id, so that form is the common case. The binding
        is viewer-independent; the viewer-scoped ``messages.read`` verdict is
        still batched separately. A tombstoned channel row stays absent so the
        per-row resolver keeps its fail-closed deleted filter. Absent ids
        always fall back to the per-row gate, so no verdict is widened and row
        order is untouched.
        """
        if servers is None or getattr(servers, "_setup_complete", True) is False:
            return None
        if not callable(getattr(servers, "channel_exists", None)) or not callable(
            getattr(servers, "get_channel_by_conversation", None)
        ):
            return None
        manager = None
        try:
            manager = servers._get_manager()
        except Exception:
            manager = servers if hasattr(servers, "_db") else None
        db = getattr(manager, "_db", None)
        if db is None or not hasattr(db, "fetch_all"):
            return None

        ids: List[int] = []
        seen = set()
        for raw in conversation_ids:
            key = BookmarkService._strict_conversation_key(raw)
            if key is None or key in seen:
                continue
            seen.add(key)
            ids.append(key)
        if not ids:
            return {}

        bindings: Dict[int, Any] = {}
        try:
            for start in range(0, len(ids), _BOOKMARK_CHANNEL_BINDING_CHUNK):
                chunk = ids[start : start + _BOOKMARK_CHANNEL_BINDING_CHUNK]
                wanted = set(chunk)
                placeholders = ",".join("?" for _ in chunk)
                rows = db.fetch_all(
                    "SELECT id, server_id, conversation_id, deleted FROM srv_channels "
                    f"WHERE id IN ({placeholders}) "
                    f"OR conversation_id IN ({placeholders})",
                    tuple(chunk) + tuple(chunk),
                )
                channel_rows: Dict[int, Any] = {}
                by_conversation = {}
                deleted_convs = set()
                for row in rows or []:
                    if not isinstance(row, dict):
                        continue
                    try:
                        cid = int(row["id"])
                    except (TypeError, ValueError, KeyError):
                        continue
                    if cid in wanted:
                        channel_rows[cid] = row
                    raw_conv = row.get("conversation_id")
                    if raw_conv is None:
                        continue
                    try:
                        conv = int(raw_conv)
                    except (TypeError, ValueError):
                        continue
                    if conv not in wanted:
                        continue
                    if row.get("deleted"):
                        # A tombstoned row cannot prove a binding. Leave the
                        # id out of the map so the fail-closed per-row resolver
                        # decides it (it applies the same deleted filter).
                        deleted_convs.add(conv)
                        continue
                    by_conversation.setdefault(conv, []).append(row)
                for conv in chunk:
                    if conv in channel_rows:
                        # Mirror _conversation_read_allowed's precedence: an
                        # id that exists as a channel id is resolved through
                        # get_channel(channel_id), never the conversation
                        # link. Only the binding is proven here; the live
                        # messages.read verdict stays viewer-scoped in
                        # _batch_messages_read_verdicts. A tombstoned row is
                        # left to the per-row resolver, which applies the
                        # same deleted filter and denies it.
                        row = channel_rows[conv]
                        if row.get("deleted"):
                            continue
                        try:
                            server_id = int(row["server_id"])
                        except (TypeError, ValueError, KeyError):
                            bindings[conv] = False  # fail closed
                            continue
                        if not server_id:
                            bindings[conv] = False  # no server: deny
                            continue
                        bindings[conv] = (conv, server_id)
                        continue
                    exact = [
                        row
                        for row in by_conversation.get(conv) or []
                        if int(row["conversation_id"]) == conv
                    ]
                    if not exact:
                        if conv in deleted_convs:
                            continue  # unproven -> per-row fallback
                        bindings[conv] = None
                        continue
                    row = exact[0]
                    try:
                        bindings[conv] = (int(row["id"]), int(row["server_id"]))
                    except (TypeError, ValueError, KeyError):
                        bindings[conv] = False  # fail closed
        except Exception as exc:
            logger.debug(f"bookmark channel binding batch failed: {exc}")
            return None
        return bindings

    @staticmethod
    def _server_channel_read_allowed(servers, user_id, server_id, channel_id) -> bool:
        """Viewer-specific ``messages.read`` verdict for a proven channel."""
        if servers is None:
            return False
        has_permission = getattr(servers, "has_permission", None)
        if not callable(has_permission):
            return False
        try:
            return bool(has_permission(user_id, server_id, "messages.read", channel_id))
        except Exception:
            return False

    @staticmethod
    def _batch_messages_read_verdicts(servers, user_id: int, bindings: Dict[int, Any]):
        """Pre-resolve the page's ``messages.read`` verdicts per server.

        ``_server_channel_read_allowed`` used to be called once for every
        distinct conversation on the page. Each call walks the caller's base
        permissions, roles and channel overrides just to answer one boolean,
        so a 200-row page spanning 200 channels paid 200 near-identical
        authorisation resolves. The servers role handler already exposes a
        set-based equivalent (``get_permissions_batch``) -- the same bulk source
        ``last_chat`` uses for its recent-chat read gate -- which resolves the
        whole page with one bounded call per server and applies the identical
        live grant.

        ``bindings`` maps a strict-int conversation id to ``None`` (DM/group),
        ``False`` (fail closed) or ``(channel_id, server_id)``. Only proven
        tuples enter the batch; strict snowflake parsing keeps malformed ids
        out of the bind list. Verdicts are keyed by strict-int channel id, and
        any channel the batch did not prove is absent so the caller keeps the
        authoritative per-channel check (which is itself fail closed). A
        missing/failing bulk resolver returns ``None`` so callers retain the
        original per-row path for alternate servers modules and store outages.
        """
        if servers is None:
            return None
        role_handler = getattr(servers, "role_handler", None)
        batch = getattr(role_handler, "get_permissions_batch", None)
        if not callable(batch):
            return None

        by_server: Dict[int, set] = {}
        for gate in bindings.values():
            if not isinstance(gate, tuple) or len(gate) != 2:
                continue
            channel_id = BookmarkService._strict_conversation_key(gate[0])
            server_id = BookmarkService._strict_conversation_key(gate[1])
            if channel_id is None or server_id is None:
                continue
            by_server.setdefault(server_id, set()).add(channel_id)
        if not by_server:
            return {}

        verdicts: Dict[int, bool] = {}
        for server_id, channel_ids in by_server.items():
            ordered = sorted(channel_ids)
            for start in range(0, len(ordered), _BOOKMARK_READ_VERDICT_CHUNK):
                chunk = ordered[start : start + _BOOKMARK_READ_VERDICT_CHUNK]
                try:
                    resolved = batch(user_id, server_id, chunk) or {}
                except Exception as exc:
                    logger.debug(f"bookmark read verdict batch failed: {exc}")
                    return None
                if not isinstance(resolved, dict):
                    # An unrecognised bulk result is unproven: keep the
                    # original per-row gate instead of guessing a verdict.
                    return None
                for raw_channel_id, perms in resolved.items():
                    channel_id = BookmarkService._strict_conversation_key(
                        raw_channel_id
                    )
                    if channel_id is None or not isinstance(perms, dict):
                        continue
                    verdicts[channel_id] = bool(perms.get("messages.read", False))
        return verdicts

    def _read_verdicts(
        self, user_id: int, conversation_ids: List[Any]
    ) -> Dict[int, bool]:
        """Resolve the page's ``messages.read`` verdicts with a bounded read.

        The conversation -> channel binding is viewer-independent and used to
        be re-read with one ``channel_exists`` plus one
        ``get_channel_by_conversation`` query per distinct conversation. Those
        reads are now folded into one bounded ``IN`` query per chunk, while the
        viewer-specific verdict is pre-resolved in one bounded
        ``get_permissions_batch`` call per server (see
        :meth:`_batch_messages_read_verdicts`) instead of one ``has_permission``
        walk per proven channel. A conversation the bulk binding read could not
        prove (channel-id form, malformed row, failed/unwired store) keeps the
        original fail-closed per-row resolver. Every verdict is stored by
        strict-int conversation id, preserving page order, and an unresolved
        verdict is ``False`` so the row is dropped rather than trusted.
        """
        keys: List[int] = []
        seen = set()
        for raw in conversation_ids:
            key = self._strict_conversation_key(raw)
            if key is None or key in seen:
                continue
            seen.add(key)
            keys.append(key)
        if not keys:
            return {}

        try:
            import src.api as api

            servers = api.get_servers()
        except Exception:
            servers = None

        bindings = self._bulk_conversation_channel_bindings(servers, keys)
        bulk_verdicts = (
            self._batch_messages_read_verdicts(servers, user_id, bindings)
            if bindings is not None
            else None
        )
        verdicts: Dict[int, bool] = {}
        for key in keys:
            try:
                if bindings is not None and key in bindings:
                    gate = bindings[key]
                    if gate is None:
                        verdicts[key] = True  # DM/group: no channel read gate
                    elif gate is False:
                        verdicts[key] = False  # fail closed
                    else:
                        channel_id, server_id = gate
                        channel_key = self._strict_conversation_key(channel_id)
                        if (
                            bulk_verdicts is not None
                            and channel_key is not None
                            and channel_key in bulk_verdicts
                        ):
                            # One bulk answer replaces one permission walk per
                            # channel; an unproven channel keeps the original
                            # authoritative check below (both fail closed).
                            verdicts[key] = bulk_verdicts[channel_key]
                        else:
                            verdicts[key] = self._server_channel_read_allowed(
                                servers, user_id, server_id, channel_id
                            )
                else:
                    verdicts[key] = bool(self._conversation_read_allowed(user_id, key))
            except Exception as verdict_error:
                logger.debug(f"bookmark read verdict failed: {verdict_error}")
                verdicts[key] = False
        return verdicts

    def _ensure_list_access(self, user_id: int, conversation_id: Optional[int]) -> None:
        """Gate conversation-scoped bookmark listing on participation.

        Raises ``PermissionError`` when the caller is not a participant of
        the requested conversation. Route layers MUST map this to HTTP 404
        (same oracle contract as :meth:`_ensure_bookmark_access`).
        """
        if conversation_id is None:
            return
        participant_svc = (
            getattr(self._messaging, "_participant_svc", None)
            if self._messaging
            else None
        )
        try:
            if participant_svc is not None:
                allowed = participant_svc.is_participant(conversation_id, user_id)
            else:
                row = self._db.fetch_one(
                    "SELECT 1 FROM msg_participants WHERE conversation_id = ? "
                    "AND user_id = ?",
                    (conversation_id, user_id),
                )
                allowed = row is not None
        except Exception:
            allowed = False
        if not allowed:
            raise PermissionError("Not a participant in this conversation")
        # Participation alone does not authorize a server-channel read (see
        # _conversation_read_allowed). Keep the denial as PermissionError so the
        # route's existing 404 oracle contract is unchanged.
        if not self._conversation_read_allowed(user_id, conversation_id):
            raise PermissionError("No read access to this conversation")

    def add_bookmark(
        self,
        user_id: int,
        message_id: int,
        conversation_id: int,
        label: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Bookmark a message for a user.

        Args:
            user_id: ID of the user bookmarking
            message_id: ID of the message to bookmark
            conversation_id: ID of the conversation the message is in
            label: Optional label for the bookmark

        Returns:
            Bookmark record dict
        """
        # H2 FIX: the caller must be a participant of the conversation the
        # bookmark claims, and the message must actually exist inside that
        # conversation. Without this, arbitrary message/conversation ids could
        # be probed and foreign (possibly private) content referenced.
        self._ensure_bookmark_access(user_id, message_id, conversation_id)

        # Check limit
        count_row = self._db.fetch_one(
            "SELECT COUNT(*) as count FROM user_bookmarks WHERE user_id = ?",
            (user_id,),
        )
        count = (
            (count_row["count"] if isinstance(count_row, dict) else count_row[0])
            if count_row
            else 0
        )
        if count >= self.MAX_BOOKMARKS_PER_USER:
            raise ValueError(
                f"Maximum {self.MAX_BOOKMARKS_PER_USER} bookmarks per user"
            )

        # Validate label
        if label:
            label = label.strip()[: self.MAX_LABEL_LENGTH]

        # Check if already bookmarked
        existing = self._db.fetch_one(
            "SELECT id FROM user_bookmarks WHERE user_id = ? AND message_id = ?",
            (user_id, message_id),
        )
        if existing:
            # Update label if provided
            if label is not None:
                existing_id = (
                    existing["id"] if isinstance(existing, dict) else existing[0]
                )
                self._db.execute(
                    "UPDATE user_bookmarks SET label = ? WHERE id = ?",
                    (label, existing_id),
                )
            existing_id = existing["id"] if isinstance(existing, dict) else existing[0]
            row = self._db.fetch_one(
                "SELECT * FROM user_bookmarks WHERE id = ?", (existing_id,)
            )
            return dict(row) if row else {}

        now = self._get_timestamp()
        bookmark_id = self._generate_id()

        # TOCTOU fix: the advisory COUNT above is only a fast-fail (it can be
        # stale under a concurrent writer). The INSERT itself re-counts in the
        # same statement, so a user can never be pushed past the cap. A denied
        # guarded INSERT reports rowcount 0; PostgreSQL additionally serializes
        # concurrent creates for this user via _insert_within_quota.
        inserted = self._insert_within_quota(
            """INSERT INTO user_bookmarks (id, user_id, message_id, conversation_id, label, created_at)
               SELECT ?, ?, ?, ?, ?, ?
               WHERE (SELECT COUNT(*) FROM user_bookmarks WHERE user_id = ?) < ?""",
            (
                bookmark_id,
                user_id,
                message_id,
                conversation_id,
                label,
                now,
                user_id,
                self.MAX_BOOKMARKS_PER_USER,
            ),
            user_id,
        )
        if inserted <= 0:
            raise ValueError(
                f"Maximum {self.MAX_BOOKMARKS_PER_USER} bookmarks per user"
            )

        logger.debug(f"User {user_id} bookmarked message {message_id}")
        row = self._db.fetch_one(
            "SELECT * FROM user_bookmarks WHERE id = ?", (bookmark_id,)
        )
        return dict(row) if row else {}

    def remove_bookmark(self, user_id: int, message_id: int) -> bool:
        """Remove a bookmark for a user."""
        self._db.execute(
            "DELETE FROM user_bookmarks WHERE user_id = ? AND message_id = ?",
            (user_id, message_id),
        )
        return True

    def get_bookmarks(
        self,
        user_id: int,
        conversation_id: Optional[int] = None,
        limit: int = 50,
        before_id: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """Get bookmarks for a user, optionally filtered by conversation.

        M8: a conversation-scoped listing requires participation in that
        conversation (raises ``PermissionError``, mapped to 404 by the
        route), and rows pointing at messages the caller can no longer view
        (deleted, or access revoked) are silently dropped so listing can
        never leak inaccessible message metadata.
        """
        # Gate the conversation filter first so probing conversation IDs
        # cannot distinguish "empty" from "no access" (route maps to 404).
        self._ensure_list_access(user_id, conversation_id)
        # Clamp on BOTH sides: SQLite treats LIMIT -1 as *unlimited*, and a
        # huge positive limit bypassed the page cap just as effectively. Each
        # returned row also costs a message-fetch/enrichment query, making an
        # unbounded read a cheap denial-of-service primitive.
        try:
            requested = int(limit)
        except (TypeError, ValueError):
            requested = 0
        limit = max(0, min(requested, self.MAX_LIST_LIMIT))
        query = "SELECT * FROM user_bookmarks WHERE user_id = ?"
        params: list = [user_id]

        if conversation_id:
            query += " AND conversation_id = ?"
            params.append(conversation_id)

        if before_id:
            query += " AND id < ?"
            params.append(before_id)

        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        rows = self._db.fetch_all(query, tuple(params))

        # Normalize rows once. Enrichment used to call ``get_message`` once per
        # row -- each call paying a message-row query, a participant probe, a
        # pin query and an attachment query. Resolve all message ids in one
        # bounded fan-out instead, keeping the same view gate (a message the
        # caller cannot see is still dropped, never leaked).
        normalized = [
            dict(row)
            if isinstance(row, dict)
            else {
                "id": row[0],
                "user_id": row[1],
                "message_id": row[2],
                "conversation_id": row[3],
                "label": row[4],
                "created_at": row[5],
            }
            for row in rows
        ]

        # The primary view gate lives in ``self._messaging``. When it is not
        # available the listing must still never expose metadata for messages
        # the caller cannot view, so run every row through the fail-closed
        # probe (message row + participant table) instead of returning the raw
        # bookmark rows unchecked.
        if not self._messaging:
            return [
                data
                for data in normalized
                if self._is_viewable_by(user_id, data["message_id"])
            ]

        # A real bulk resolver returns an id -> message mapping. Anything else
        # (a legacy/stub messaging object that only implements get_message)
        # means we fall back to the per-row path so the listing contract holds.
        messages = None
        bulk = getattr(self._messaging, "get_messages_by_ids", None)
        if callable(bulk):
            try:
                candidate = bulk(user_id, [data["message_id"] for data in normalized])
                if isinstance(candidate, dict):
                    messages = candidate
            except Exception as enrich_error:
                logger.debug(f"bookmark bulk enrichment failed: {enrich_error}")

        # Resolve the channel read gate for the whole page at once instead of
        # once per row. _read_verdicts folds the viewer-independent
        # channel-binding reads into bounded IN queries and evaluates the live
        # messages.read grant per proven channel for this owner, keyed by the
        # strictly-coerced conversation id so an unproven row stays denied.
        ids = [data["conversation_id"] for data in normalized]
        read_verdicts = self._read_verdicts(user_id, ids)

        results = []
        for data in normalized:
            try:
                if messages is not None:
                    mid = data["message_id"]
                    msg = messages.get(mid)
                    if msg is None:
                        # Ids travel as ints through the bulk resolver; stored
                        # rows may carry the snowflake as a string.
                        try:
                            msg = messages.get(int(mid))
                        except (TypeError, ValueError):
                            msg = None
                else:
                    msg = self._messaging.get_message(user_id, data["message_id"])
                if not msg:
                    # Not viewable (deleted or no longer a participant):
                    # drop rather than leak metadata.
                    continue
                # The bulk resolver's gate is participation-only; a server
                # member denied messages.read on the backing channel must not
                # receive this row's content from an unfiltered listing either.
                # Verdicts are looked up, not recomputed: they were resolved once
                # per distinct conversation above, and an id that cannot be
                # normalized has no verdict (so it stays denied).
                conv_key = self._strict_conversation_key(data["conversation_id"])
                if conv_key is None or not read_verdicts.get(conv_key, False):
                    continue
                data["content_preview"] = (msg.content or "")[:200]
                data["author_id"] = msg.author_id
                data["message_created_at"] = msg.created_at
            except Exception as enrich_error:
                # The view gate could not be evaluated. Fail closed: a row
                # whose visibility is unknown must never be returned, or a
                # transient error becomes a metadata leak for messages the
                # caller can no longer view (the invariant documented above).
                # The direct probe is itself fail-closed on missing rows.
                logger.debug(f"bookmark enrichment failed: {enrich_error}")
                if not self._is_viewable_by(user_id, data["message_id"]):
                    continue
            results.append(data)
        return results

    def get_bookmark_count(self, user_id: int) -> int:
        """Get the number of bookmarks for a user."""
        row = self._db.fetch_one(
            "SELECT COUNT(*) as count FROM user_bookmarks WHERE user_id = ?",
            (user_id,),
        )
        return (row["count"] if isinstance(row, dict) else row[0]) if row else 0

    def is_bookmarked(self, user_id: int, message_id: int) -> bool:
        """Check if a message is bookmarked by a user."""
        row = self._db.fetch_one(
            "SELECT 1 FROM user_bookmarks WHERE user_id = ? AND message_id = ?",
            (user_id, message_id),
        )
        return row is not None
