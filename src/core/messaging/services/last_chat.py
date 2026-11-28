"""
Last chat service - Tracks and restores the user's last active conversation.

Provides functionality to save, retrieve, and restore the last conversation
a user was viewing, enabling seamless session continuity across reconnects
and page refreshes.
"""

import time
from typing import Optional, Dict, Any, List

import utils.logger as logger
from src.utils.encryption import generate_snowflake_id
from src.core.database import cache_get, cache_set, cache_delete
from src.core.security.hardening import HardeningViolation, parse_id

# A full page of recent chats used to pay one ``get_channel`` plus one
# ``has_permission`` (messages.read) per server-channel row. Resolve the whole
# page's verdicts with ONE bounded ``get_permissions_batch`` call per server
# instead. Chunking keeps the IN-list under the DB bind ceiling even if a
# caller supplies more rows than the route's cap.
_RECENT_CHAT_BATCH_CHUNK = 500

# The per-row channel-gate resolver issued ``channel_exists`` plus
# ``get_channel_by_conversation`` for every recent-chat row. Both are
# membership-agnostic reads over ``srv_channels``, so bind the page's ids in
# one bounded IN query per chunk. Keep the ceiling below SQLite's variable
# limit even with two bind lists in one statement.
_RECENT_CHAT_CHANNEL_BATCH_CHUNK = 400

# ``user_last_chat`` columns in schema order (see
# ``src/core/chat_tracking/schema.py``). ``fetch_one``/``fetch_all`` may
# return a mapping or a bare tuple depending on the database adapter (see
# docs/admin-hardening.md); tuple rows from ``SELECT *`` follow this order.
_LAST_CHAT_COLUMNS = (
    "id",
    "user_id",
    "conversation_id",
    "last_message_id",
    "scroll_position",
    "updated_at",
)

# ``get_recent_chats`` selects these columns in this exact order.
_RECENT_CHAT_COLUMNS = (
    "conversation_id",
    "accessed_at",
    "unread_count",
    "last_message_at",
    "last_message_id",
)


def _last_chat_row_to_dict(row) -> Dict[str, Any]:
    """Normalise a mapping or tuple ``user_last_chat`` row to a dict."""
    if isinstance(row, dict):
        return dict(row)
    return dict(zip(_LAST_CHAT_COLUMNS, row))


def _recent_chat_row_to_dict(row) -> Dict[str, Any]:
    """Normalise a mapping or tuple recent-chat join row to a dict."""
    if isinstance(row, dict):
        return dict(row)
    return dict(zip(_RECENT_CHAT_COLUMNS, row))


class LastChatService:
    """Service for managing user's last active chat state."""

    CACHE_TTL = 86400  # 24 hours
    MAX_HISTORY = 10  # Max recent chats tracked per user

    def __init__(self, db, participant_svc=None):
        self._db = db
        self._participant_svc = participant_svc

    def _get_timestamp(self) -> int:
        return int(time.time() * 1000)

    @staticmethod
    def _safe_int(value, default=None):
        """Coerce a value to int, returning default on failure.

        Handles legacy data where IDs may be stored as strings.
        """
        if value is None:
            return default
        try:
            return int(value)
        except (ValueError, TypeError):
            return default

    def save_last_chat(
        self,
        user_id: int,
        conversation_id: int,
        last_message_id: Optional[int],
        scroll_position: int = 0,
    ) -> Dict[str, Any]:
        """
        Save the user's last active chat state.

        Args:
            user_id: ID of the user
            conversation_id: ID of the conversation
            last_message_id: ID of the last visible message
            scroll_position: Optional scroll position for restoration

        Returns:
            Saved state record dict
        """
        now = self._get_timestamp()

        # Authorization MUST fail closed. This check used to be guarded by
        # ``if self._participant_svc and ...``: when no participation checker
        # was available (messaging module not initialised, or a manager
        # implementation without ``_participant_svc``), it was silently skipped
        # and any user could point their last-chat state at a conversation they
        # do not belong to (poisoning recent-chat/last-message restoration with
        # an arbitrary conversation/message id). Every other messaging write
        # path denies when the checker is missing (see forwarding.py). Mirror
        # that policy: no checker => no save.
        if not self._participant_svc:
            raise PermissionError("Cannot verify conversation participation")
        if not self._participant_svc.is_participant(conversation_id, user_id):
            raise PermissionError("Not a participant in this conversation")

        # Upsert the last chat record
        existing = self._db.fetch_one(
            "SELECT id FROM user_last_chat WHERE user_id = ?",
            (user_id,),
        )

        if existing:
            self._db.execute(
                """UPDATE user_last_chat
                   SET conversation_id = ?, last_message_id = ?, scroll_position = ?,
                       updated_at = ?
                   WHERE user_id = ?""",
                (conversation_id, last_message_id, scroll_position, now, user_id),
            )
        else:
            record_id = self._generate_id()
            self._db.execute(
                """INSERT INTO user_last_chat
                   (id, user_id, conversation_id, last_message_id, scroll_position, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    record_id,
                    user_id,
                    conversation_id,
                    last_message_id,
                    scroll_position,
                    now,
                ),
            )

        # Save to Valkey with TTL
        cache_key = f"last_chat:{user_id}"
        cache_data = {
            "conversation_id": conversation_id,
            "last_message_id": last_message_id,
            "scroll_position": scroll_position,
            "updated_at": now,
        }
        cache_set(cache_key, cache_data, ttl=self.CACHE_TTL)

        logger.debug(
            f"Saved last chat for user {user_id}: conversation {conversation_id}"
        )
        self._add_to_history(user_id, conversation_id)
        result = self.get_last_chat(user_id)
        return result if result is not None else {}

    def get_last_chat(self, user_id: int) -> Optional[Dict[str, Any]]:
        """
        Get the user's last active chat state.

        Args:
            user_id: ID of the user

        Returns:
            Last chat state dict or None if not found
        """
        # Try cache first
        cache_key = f"last_chat:{user_id}"
        cached = cache_get(cache_key)
        if cached:
            # The L1 tier hands out its stored object by reference: normalize
            # a copy so one request cannot rewrite the shared cached dict for
            # every other request in this worker (and drift from Valkey).
            cached = dict(cached)
            # Coerce legacy string IDs to int for type compatibility
            conv_id = self._safe_int(cached.get("conversation_id"))
            msg_id = self._safe_int(cached.get("last_message_id"))
            scroll_pos = self._safe_int(cached.get("scroll_position"), default=0)
            # Update cached dict with coerced values
            cached["conversation_id"] = conv_id
            cached["last_message_id"] = msg_id
            cached["scroll_position"] = scroll_pos
            # Authorization must fail CLOSED, exactly like save_last_chat.
            # A missing participation checker is not a grant: returning the
            # cached state when we cannot prove membership would expose a
            # conversation the user was removed from during the cache TTL.
            if conv_id:
                allowed = (
                    bool(self._participant_svc.is_participant(conv_id, user_id))
                    if self._participant_svc
                    else False
                ) and self._conversation_read_allowed(user_id, conv_id)
                if allowed:
                    return cached
                cache_delete(cache_key)
                return None
            # A state row with no conversation cannot be authorized at all.
            cache_delete(cache_key)
            return None

        # Fall back to database
        row = self._db.fetch_one(
            "SELECT * FROM user_last_chat WHERE user_id = ?",
            (user_id,),
        )
        if not row:
            return None

        data = _last_chat_row_to_dict(row)

        # Verify user is still a participant, failing closed when the checker
        # is unavailable (same contract as the cache-hit path above and as
        # save_last_chat).  A stale row must not become readable just because
        # the messaging module failed to initialise.
        conv_id = data.get("conversation_id")
        if conv_id:
            gate_conv_id = self._safe_int(conv_id)
            allowed = (
                bool(self._participant_svc.is_participant(conv_id, user_id))
                if self._participant_svc
                else False
            ) and (
                gate_conv_id is not None
                and self._conversation_read_allowed(user_id, gate_conv_id)
            )
            if not allowed:
                # Clean up stale record
                self._db.execute(
                    "DELETE FROM user_last_chat WHERE user_id = ?",
                    (user_id,),
                )
                return None
        else:
            # No conversation id means the state cannot be authorized.
            self._db.execute(
                "DELETE FROM user_last_chat WHERE user_id = ?",
                (user_id,),
            )
            return None

        # Coerce legacy string IDs to int for type compatibility
        conv_id = self._safe_int(data.get("conversation_id"))
        msg_id = self._safe_int(data.get("last_message_id"))
        scroll_pos = self._safe_int(data.get("scroll_position"), default=0)

        result = {
            "conversation_id": conv_id,
            "last_message_id": msg_id,
            "scroll_position": scroll_pos,
            "updated_at": data.get("updated_at"),
        }

        # Cache it
        cache_set(cache_key, result, ttl=self.CACHE_TTL)

        return result

    @staticmethod
    def _get_servers_module():
        """Resolve the servers module lazily; an unproven lookup is ``None``."""
        try:
            import src.api as api

            return api.get_servers()
        except Exception:
            return None

    def _read_gate_channel_map(
        self, conversation_ids: List[int]
    ) -> Optional[Dict[int, Optional[Dict[str, Any]]]]:
        """Resolve the page's backing server channels in one query.

        ``_conversation_read_allowed`` asks the servers module whether a
        conversation is a server channel before it can apply the read grant,
        and that question costs two queries per row (an existence probe, then
        the reverse lookup). For a page of DMs both come back empty, so a
        ten-row page spent twenty queries to learn nothing. The bulk resolver
        answers the same question for the whole page at once; the per-row
        answer for every id it returns is identical to the single lookup.

        Returns ``None`` when the bulk resolver or the servers module is not
        available, so the caller keeps the per-row path (and its fail-closed
        behaviour) unchanged.
        """
        try:
            import src.api as api

            servers = api.get_servers()
        except Exception:
            return None
        if servers is None or getattr(servers, "_setup_complete", True) is False:
            return None
        bulk = getattr(servers, "get_channels_by_conversations", None)
        if not callable(bulk):
            return None
        try:
            resolved = bulk(conversation_ids)
        except Exception:
            return None
        return resolved if isinstance(resolved, dict) else None

    @staticmethod
    def _resolve_conversation_channel(user_id, conversation_id, servers):
        """Resolve the server channel behind a conversation, membership-agnosticly.

        Returns ``(channel_id, server_id)`` when a per-channel read gate
        applies, ``None`` for a genuine DM/group (or a store with no channel
        table), and ``False`` when the channel or its scope cannot be proven
        (fail closed). Both the channel-id and conversation-id forms are
        accepted, exactly as the original gate did.
        """
        if servers is None:
            # A private-channel alias can exist in the DB independently of the
            # servers module, so skipping the gate would leak a denied
            # channel's unread count and last-message metadata (the
            # unwired-dependency invariant in
            # src/tests/api/test_unwired_dependency_fails_closed.py).
            return False
        if getattr(servers, "_setup_complete", True) is False:
            # Present but uninitialized: no server-channel store exists in
            # this runtime, so a DM/group is the only possible conversation.
            return None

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
            return None  # genuine DM/group conversation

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
        return (channel_id, server_id)

    @staticmethod
    def _bulk_conversation_channel_bindings(servers, conversation_ids):
        """Resolve the page's membership-agnostic channel bindings in bulk.

        ``_resolve_conversation_channel`` used to pay one ``channel_exists``
        probe plus (for non-channel-id conversations) one
        ``get_channel_by_conversation`` probe per row. Both probes are plain
        SQL reads over ``srv_channels`` with no viewer state, so the whole
        page is resolved with one bounded ``IN`` query per chunk. Anything the
        bulk read cannot prove is left out of the map so the caller keeps the
        exact per-row resolver: channel-id form rows (whose verdict still
        needs the viewer-scoped ``get_channel``), alternate servers modules
        without a manager/DB, uninitialised stores, and transient failures.
        No gate is widened and the caller's page order is untouched.
        """
        if servers is None:
            return None
        if getattr(servers, "_setup_complete", True) is False:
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

        bindings: Dict[int, Any] = {}
        try:
            for start in range(
                0, len(conversation_ids), _RECENT_CHAT_CHANNEL_BATCH_CHUNK
            ):
                chunk = conversation_ids[
                    start : start + _RECENT_CHAT_CHANNEL_BATCH_CHUNK
                ]
                wanted = set(chunk)
                placeholders = ",".join("?" for _ in chunk)
                rows = db.fetch_all(
                    "SELECT id, server_id, conversation_id, deleted FROM srv_channels "
                    f"WHERE id IN ({placeholders}) "
                    f"OR conversation_id IN ({placeholders})",
                    tuple(chunk) + tuple(chunk),
                )
                by_channel_id = set()
                by_conversation = {}
                for row in rows or []:
                    # Canonical adapters return dict-style rows; anything else
                    # is left unresolved so the per-row gate decides.
                    if not isinstance(row, dict):
                        continue
                    try:
                        cid = int(row["id"])
                    except (TypeError, ValueError, KeyError):
                        continue
                    if cid in wanted:
                        by_channel_id.add(cid)
                    raw_conv = row.get("conversation_id")
                    if raw_conv is None:
                        continue
                    try:
                        conv = int(raw_conv)
                    except (TypeError, ValueError):
                        continue
                    if conv in wanted:
                        by_conversation.setdefault(conv, []).append(row)
                for conv in chunk:
                    # The channel-id form reports "exists" even for a deleted
                    # row, and the old resolver still asks the viewer-scoped
                    # ``get_channel`` for server_id. Keep that path verbatim.
                    if conv in by_channel_id:
                        continue
                    exact = []
                    for row in by_conversation.get(conv) or []:
                        if row.get("deleted"):
                            continue
                        try:
                            match_conv = int(row.get("conversation_id"))
                        except (TypeError, ValueError):
                            continue
                        if match_conv == conv:
                            exact.append(row)
                    if not exact:
                        bindings[conv] = None  # genuine DM/group: no gate
                        continue
                    row = exact[0]
                    try:
                        channel_id = int(row["id"])
                        server_id = int(row["server_id"])
                    except (TypeError, ValueError, KeyError):
                        bindings[conv] = False  # fail closed
                        continue
                    bindings[conv] = (channel_id, server_id)
        except Exception as exc:
            logger.debug(f"recent-chat channel binding batch failed: {exc}")
            return None
        return bindings

    @classmethod
    def _batch_resolve_conversation_channels(
        cls, user_id, normalized, servers, channel_map=None
    ):
        """Resolve a whole page's channel gates, preserving page order.

        The servers-provided bulk ``channel_map`` (see
        ``_read_gate_channel_map``) is consulted first wherever it has an
        answer; the bounded local DB batch and the original per-row resolver
        remain the fallback. Both bulk sources together avoid per-row queries
        without widening any fail-closed gate.
        """
        conv_ids: List[int] = []
        seen = set()
        for data in normalized:
            raw_conv = data.get("conversation_id")
            if not raw_conv:
                continue
            try:
                conv_id = parse_id(raw_conv, "conversation_id")
            except (HardeningViolation, TypeError, ValueError):
                continue
            if conv_id in seen:
                continue
            seen.add(conv_id)
            conv_ids.append(conv_id)
        if not conv_ids:
            return {}
        bindings = cls._bulk_conversation_channel_bindings(servers, conv_ids)
        resolved = {}
        for conv_id in conv_ids:
            # One bulk answer from the servers resolver replaces two probes
            # per row. Only positive bindings and explicit non-channel entries
            # are trusted; anything omitted or ambiguous keeps the local batch
            # and per-row gate verbatim (no widening).
            info = None
            has_info = False
            if channel_map is not None:
                for key in (conv_id, str(conv_id)):
                    try:
                        if key in channel_map:
                            info = channel_map[key]
                            has_info = True
                            break
                    except (TypeError, KeyError):
                        continue
            if has_info:
                if not isinstance(info, dict):
                    resolved[conv_id] = None  # not a server channel
                    continue
                channel_id = info.get("id")
                server_id = info.get("server_id")
                if channel_id is None:
                    resolved[conv_id] = None
                    continue
                if server_id is not None:
                    resolved[conv_id] = (channel_id, server_id)
                    continue
            if bindings is not None and conv_id in bindings:
                resolved[conv_id] = bindings[conv_id]
            else:
                resolved[conv_id] = cls._resolve_conversation_channel(
                    user_id, conv_id, servers
                )
        return resolved

    @staticmethod
    def _has_channel_read_permission(user_id, server_id, channel_id, servers):
        """The original, fail-closed per-row ``messages.read`` gate."""
        has_permission = getattr(servers, "has_permission", None)
        if not callable(has_permission):
            return False
        try:
            return bool(has_permission(user_id, server_id, "messages.read", channel_id))
        except Exception:
            return False

    def _batch_recent_chat_read_verdicts(self, user_id, resolved, servers):
        """Pre-resolve the page's ``messages.read`` verdicts, keyed by channel id.

        ``resolved`` maps a strict-int conversation id to its backing
        ``(channel_id, server_id)`` tuple, ``None`` (no gate) or ``False``
        (fail closed). Only tuples enter the batch. Strict snowflake parsing
        keeps malformed ids out of the bind list, and verdicts for ids the
        batch did not prove are absent so the caller fails closed. A missing or
        failing bulk resolver returns ``None`` so callers keep the original
        per-row gate: it is itself fail closed and preserves authorization for
        alternate servers modules and transient store outages.
        """
        if not callable(getattr(servers, "has_permission", None)):
            return None
        role_handler = getattr(servers, "role_handler", None)
        batch = getattr(role_handler, "get_permissions_batch", None)
        if not callable(batch):
            return None

        by_server = {}
        for gate in resolved.values():
            if not isinstance(gate, tuple) or len(gate) != 2:
                continue
            channel_id, server_id = gate
            try:
                cid = parse_id(channel_id, "channel_id")
                sid = parse_id(server_id, "server_id")
            except (HardeningViolation, TypeError, ValueError):
                continue
            by_server.setdefault(sid, set()).add(cid)

        verdicts = {}
        for sid, channel_ids in by_server.items():
            ordered = sorted(channel_ids)
            for start in range(0, len(ordered), _RECENT_CHAT_BATCH_CHUNK):
                chunk = ordered[start : start + _RECENT_CHAT_BATCH_CHUNK]
                try:
                    resolved_perms = batch(user_id, sid, chunk) or {}
                except Exception as exc:
                    logger.debug(f"recent-chat read gate batch failed: {exc}")
                    return None
                if not isinstance(resolved_perms, dict):
                    # An unrecognised bulk result is unproven: keep the
                    # original per-row gate instead of guessing a verdict.
                    return None
                for raw_channel_id, perms in resolved_perms.items():
                    try:
                        key = parse_id(raw_channel_id, "channel_id")
                    except (HardeningViolation, TypeError, ValueError):
                        continue
                    if not isinstance(perms, dict):
                        continue
                    verdicts[key] = bool(perms.get("messages.read", False))
        return verdicts

    def _conversation_read_allowed(
        self,
        user_id: int,
        conversation_id: int,
        channel_map=None,
        *,
        servers=None,
    ) -> bool:
        """Standalone, per-row gate: kept for direct callers and as the fallback.

        ``channel_map`` is the page-level bulk channel map from
        ``_read_gate_channel_map``; the original per-row resolver still decides
        anything it cannot prove. Both paths deny when the servers module is
        unavailable and admit only DM/group when the store is uninitialised.
        """
        if servers is None:
            servers = self._get_servers_module()
        if servers is None:
            return False
        if getattr(servers, "_setup_complete", True) is False:
            return True
        if channel_map is None:
            gate = self._resolve_conversation_channel(
                user_id, conversation_id, servers
            )
        else:
            info = channel_map.get(int(conversation_id))
            if not isinstance(info, dict):
                return True  # genuine DM/group conversation
            channel_id = info.get("id")
            server_id = info.get("server_id")
            if channel_id is None:
                return True
            if server_id is None:
                # Channel id known but scope unproven: keep the viewer-scoped
                # resolver instead of guessing a server id.
                gate = self._resolve_conversation_channel(
                    user_id, conversation_id, servers
                )
            else:
                gate = (channel_id, server_id)
        if gate is None:
            return True  # genuine DM/group: no channel read gate applies
        if gate is False:
            return False
        channel_id, server_id = gate
        return self._has_channel_read_permission(
            user_id, server_id, channel_id, servers
        )

    def get_recent_chats(self, user_id: int, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Get the user's recent chat history.

        Returns conversations ordered by most recently accessed,
        with the last message preview if available.
        """
        # Clamp from below too: SQLite treats LIMIT -1 as *unlimited*, so a
        # negative limit would bypass the page cap and dump the whole table.
        limit = max(0, min(limit, self.MAX_HISTORY))

        # Fail closed: a recent-chat row can only be returned after proving the
        # viewer still participates in its conversation.  With no checker that
        # proof is impossible, so an unavailable messaging module must not turn
        # this into an unchecked history dump (mirrors save_last_chat and
        # get_last_chat, which both deny when the checker is missing).
        checker = self._participant_svc
        if not checker:
            return []

        rows = self._db.fetch_all(
            """SELECT h.conversation_id, h.accessed_at, h.unread_count,
                      c.last_message_at, c.last_message_id
               FROM user_recent_chats h
               LEFT JOIN msg_conversations c ON h.conversation_id = c.id
               WHERE h.user_id = ?
               ORDER BY h.accessed_at DESC
               LIMIT ?""",
            (user_id, limit),
        )

        # Resolve participation for the whole page in one bounded batch.  The
        # old loop issued a separate is_participant call per row, so the query
        # count grew with ``limit`` even though the page is capped at ten.  The
        # bulk helper preserves is_participant's full decision tree (direct
        # row, metadata / srv_channels server fallback, server membership) and
        # writes the same per-pair cache entries, so this is a pure batching
        # change with no relaxation of the authz gate.  Test doubles and older
        # manager implementations that only expose is_participant keep the
        # original per-row path.
        normalized = [_recent_chat_row_to_dict(row) for row in rows]
        bulk_check = getattr(checker, "are_participants_bulk", None)
        if bulk_check:
            allowed = bulk_check(
                [data.get("conversation_id") for data in normalized], user_id
            )
        else:
            allowed = None

        # Resolve the backing channel for every row ONCE, then pre-resolve the
        # whole page's messages.read verdicts with ONE bounded bulk call per
        # server. The old path called `_conversation_read_allowed` per row,
        # which issued a get_channel plus a has_permission lookup for every
        # server-channel conversation (2N expensive resolutions, each expanding
        # owner, membership, roles and channel overrides). The gate below keeps
        # the same per-channel, fail-closed decision; only the verdict source
        # moves from N lookups to the batch map.
        servers = self._get_servers_module()
        # Resolve the page's backing channels through the servers bulk resolver
        # (one call instead of two probes per row), feeding the same resolved
        # map; unproven ids keep the local batch and per-row fallback.
        page_ids: List[int] = []
        for data in normalized:
            conv_id = data.get("conversation_id")
            if not conv_id:
                continue
            try:
                page_ids.append(parse_id(conv_id, "conversation_id"))
            except (HardeningViolation, TypeError, ValueError):
                continue
        read_gate_map = self._read_gate_channel_map(page_ids)
        resolved = self._batch_resolve_conversation_channels(
            user_id, normalized, servers, read_gate_map
        )
        verdicts = self._batch_recent_chat_read_verdicts(user_id, resolved, servers)

        # Strict-parse each raw conversation id ONCE and carry the result into
        # the emission pass below. The old path parsed every id twice (once to
        # resolve its channel, once to re-key the verdict map), paying the pure
        # snowflake check twice per row on every page. The batched channel
        # bindings above already yield the same strict-int-keyed ``resolved``
        # map, so the parsed id is reused here instead of parsing a third time.
        parsed_ids = []
        for data in normalized:
            raw_conv = data.get("conversation_id")
            if not raw_conv:
                parsed_ids.append(None)
                continue
            try:
                parsed_ids.append(parse_id(raw_conv, "conversation_id"))
            except (HardeningViolation, TypeError, ValueError):
                parsed_ids.append(None)

        results = []
        for data, conv_id in zip(normalized, parsed_ids):
            # Verify user is still a participant.  A row without a
            # conversation id cannot be authorized and is dropped.
            raw_conv = data.get("conversation_id")
            if not raw_conv:
                continue
            if conv_id is None:
                # Strict parse already failed in the resolution pass; that
                # malformed id never earned a verdict and still fails closed.
                continue
            if bulk_check is not None and allowed is not None:
                try:
                    permitted = allowed.get(int(raw_conv), False)
                except (TypeError, ValueError):
                    permitted = False
            else:
                permitted = checker.is_participant(raw_conv, user_id)
            if not permitted:
                continue

            # Reuse the strict-int conversation id parsed in the resolution
            # pass; re-parsing here was the redundant second pass.
            gate = resolved.get(conv_id, False)
            if gate is None:
                # Genuine DM/group (or a store with no channel table): no read
                # grant applies, same as the original gate.
                pass
            elif gate is False:
                continue
            else:
                channel_id, server_id = gate
                if verdicts is not None:
                    try:
                        verdict_key = parse_id(channel_id, "channel_id")
                    except (HardeningViolation, TypeError, ValueError):
                        continue
                    channel_allowed = bool(verdicts.get(verdict_key, False))
                else:
                    channel_allowed = self._has_channel_read_permission(
                        user_id, server_id, channel_id, servers
                    )
                if not channel_allowed:
                    continue
            results.append(data)

        return results

    def update_unread_count(
        self, user_id: int, conversation_id: int, count: int
    ) -> None:
        """Update unread message count for a conversation in recent chats."""
        self._db.execute(
            """UPDATE user_recent_chats
               SET unread_count = ?
               WHERE user_id = ? AND conversation_id = ?""",
            (count, user_id, conversation_id),
        )

    def clear_last_chat(self, user_id: int) -> bool:
        """Clear the user's last chat state."""
        self._db.execute(
            "DELETE FROM user_last_chat WHERE user_id = ?",
            (user_id,),
        )
        cache_key = f"last_chat:{user_id}"
        cache_delete(cache_key)
        return True

    def _add_to_history(self, user_id: int, conversation_id: int) -> None:
        """Add a conversation to the user's recent chat history."""
        now = self._get_timestamp()

        existing = self._db.fetch_one(
            "SELECT id FROM user_recent_chats WHERE user_id = ? AND conversation_id = ?",
            (user_id, conversation_id),
        )

        if existing:
            self._db.execute(
                """UPDATE user_recent_chats
                   SET accessed_at = ?, unread_count = 0
                   WHERE user_id = ? AND conversation_id = ?""",
                (now, user_id, conversation_id),
            )
        else:
            # Check if we need to evict the oldest entry
            count_row = self._db.fetch_one(
                "SELECT COUNT(*) as count FROM user_recent_chats WHERE user_id = ?",
                (user_id,),
            )
            # ``SELECT COUNT(*) ...`` yields a single-column row; read it by
            # position when the adapter returns tuples instead of mappings
            # (see docs/admin-hardening.md).
            if not count_row:
                count = 0
            elif isinstance(count_row, dict):
                count = count_row["count"]
            else:
                count = count_row[0]
            if count >= self.MAX_HISTORY:
                # Remove the oldest entry
                self._db.execute(
                    """DELETE FROM user_recent_chats
                       WHERE user_id = ? AND id NOT IN (
                           SELECT id FROM user_recent_chats
                           WHERE user_id = ?
                           ORDER BY accessed_at DESC
                           LIMIT ?
                       )""",
                    (user_id, user_id, self.MAX_HISTORY - 1),
                )

            record_id = self._generate_id()
            self._db.execute(
                """INSERT INTO user_recent_chats
                   (id, user_id, conversation_id, accessed_at, unread_count)
                   VALUES (?, ?, ?, ?, 0)""",
                (record_id, user_id, conversation_id, now),
            )

    def _generate_id(self) -> int:
        return generate_snowflake_id()
