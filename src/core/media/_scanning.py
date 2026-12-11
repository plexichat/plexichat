# pyright: reportAttributeAccessIssue=false
"""
Malware-scanning methods mixed into MediaManager.
"""

import logging
from typing import Optional, Tuple

from .models import ScanStatus
from .exceptions import MediaError
from .security import MalwareScanner
from ._like import like_contains

logger = logging.getLogger(__name__)

# Bound the IN(...) chunks used by the scan-infected fan-out. 100
# placeholders stay well below SQLite's 999-parameter ceiling and keep
# the read count at O(ceil(N / 100)) instead of one pair per message.
_BROADCAST_QUERY_BATCH = 100


class _ScanningMixin:
    """Malware-scanning methods mixed into MediaManager."""

    def _init_scanner(self) -> MalwareScanner:
        return MalwareScanner(
            host=self._config.get("scanner_host", "localhost"),
            port=self._config.get("scanner_port", 3310),
            enabled=self._config.get("scanner_enabled", False),
        )

    def scan_file(self, file_id: int) -> Tuple[ScanStatus, Optional[str]]:
        file = self.get_file(file_id)
        if not file:
            raise MediaError("File not found")
        if not self._scanner:
            return ScanStatus.SKIPPED, None
        file_data = self._storage.retrieve(file.storage_path)
        status, result = self._scanner.scan_bytes(file_data)
        self._db.execute(
            "UPDATE media_files SET scan_status = ?, scan_result = ? WHERE id = ?",
            (status.value, result, file_id),
        )
        return status, result

    def _background_scan(
        self,
        file_id: int,
        file_data: bytes,
        user_id: int,
        channel_id: Optional[int] = None,
    ) -> None:
        """Background malware scan — runs in executor after upload returns.

        Updates scan_status in DB. If INFECTED: soft-deletes the file,
        removes the attachment from any referencing messages, and broadcasts
        a WSS MESSAGE_UPDATE so clients drop the attachment.
        """
        try:
            if not self._config.get("scanner_enabled", False):
                # Scanning is intentionally disabled: SKIPPED is the correct
                # terminal state and the serve gate treats it as servable.
                self._db.execute(
                    "UPDATE media_files SET scan_status = ? WHERE id = ?",
                    (ScanStatus.SKIPPED.value, file_id),
                )
                return

            if not self._scanner:
                # Scanning is enabled but no scanner object exists: fail
                # closed (block) rather than serve the file unscanned.
                logger.error(
                    f"Background scan: scanner not initialised for file {file_id}"
                )
                self._db.execute(
                    "UPDATE media_files SET scan_status = ?, scan_result = ? WHERE id = ?",
                    (ScanStatus.ERROR.value, "scanner not initialised", file_id),
                )
                return

            if not self._scanner.is_available():
                # Scanner is configured but unreachable. Do NOT record
                # SKIPPED here: the serve gate treats SKIPPED as "scanning
                # disabled" and would serve the file unscanned. Record ERROR
                # so the file stays blocked until it is actually scanned.
                logger.error(
                    f"Background scan: scanner unreachable for file {file_id}; "
                    "recording scan ERROR"
                )
                self._db.execute(
                    "UPDATE media_files SET scan_status = ?, scan_result = ? WHERE id = ?",
                    (ScanStatus.ERROR.value, "scanner unavailable", file_id),
                )
                return

            # Large / streamed uploads are written to storage before the scan
            # runs, so the original bytes are no longer held in memory. Read
            # them back from storage so they still get scanned. (Fix: previously
            # the scan was only dispatched when ``file_data`` was in memory,
            # leaving streamed/chunked uploads stuck in PENDING forever.)
            if file_data is None:
                file = self.get_file(file_id)
                if file is None:
                    logger.error(f"Background scan: file {file_id} not found")
                    self._db.execute(
                        "UPDATE media_files SET scan_status = ?, scan_result = ? WHERE id = ?",
                        (ScanStatus.ERROR.value, "file not found", file_id),
                    )
                    return
                file_data = self._storage.retrieve(file.storage_path)
                if file_data is None:
                    logger.error(f"Background scan: could not read file {file_id}")
                    self._db.execute(
                        "UPDATE media_files SET scan_status = ?, scan_result = ? WHERE id = ?",
                        (ScanStatus.ERROR.value, "could not read file", file_id),
                    )
                    return

            status, result = self._scanner.scan_bytes(file_data)
            self._db.execute(
                "UPDATE media_files SET scan_status = ?, scan_result = ? WHERE id = ?",
                (status.value, result, file_id),
            )

            if status == ScanStatus.INFECTED:
                logger.warning(f"Malware detected in file {file_id}: {result}")
                self._handle_infected_file(file_id, user_id, channel_id)
            else:
                logger.debug(f"Scan complete for file {file_id}: {status.value}")

        except Exception as e:
            logger.error(f"Background scan failed for file {file_id}: {e}")
            try:
                self._db.execute(
                    "UPDATE media_files SET scan_status = ?, scan_result = ? WHERE id = ?",
                    (ScanStatus.ERROR.value, str(e), file_id),
                )
            except Exception as mark_err:
                logger.error(
                    f"Failed to persist scan ERROR status for file {file_id}: {mark_err}"
                )

    def _handle_infected_file(
        self,
        file_id: int,
        user_id: int,
        channel_id: Optional[int] = None,
    ) -> None:
        """Handle an infected file: soft-delete, remove from messages, notify WSS."""
        try:
            # 1. Soft-delete the media file
            self._db.execute(
                "UPDATE media_files SET deleted = 1, deleted_at = ? WHERE id = ?",
                (self._get_timestamp(), file_id),
            )
            # Identity metadata must not keep granting access to a quarantined
            # file. Invalidate by id (the cache drops both of the file's keys),
            # and drop the warmed thumbnail listing too so its URLs are not
            # served for the quarantined file until the TTL expires.
            self._invalidate_file_meta(file_id=file_id)
            self._invalidate_thumbnail_urls(file_id)

            # 2. Find all referencing attachments and soft-delete them
            stored_name_row = self._db.fetch_one(
                "SELECT filename FROM media_files WHERE id = ?", (file_id,)
            )
            if not stored_name_row:
                return
            # ``SELECT filename`` -- single column, position 0 for
            # tuple-row adapters (see docs/admin-hardening.md).
            stored_name = (
                stored_name_row["filename"]
                if isinstance(stored_name_row, dict)
                else stored_name_row[0]
            )

            # Search msg_attachments for references to this file via metadata or URL
            attachments = self._db.fetch_all(
                """SELECT id, message_id, metadata FROM msg_attachments
                   WHERE deleted = 0 AND (url LIKE ? ESCAPE '\\'
                                          OR metadata LIKE ? ESCAPE '\\')""",
                (like_contains(stored_name), like_contains(file_id)),
            )

            affected_message_ids = set()
            for att in attachments:
                # ``SELECT id, message_id, metadata`` column order.
                att_id = att["id"] if isinstance(att, dict) else att[0]
                msg_id = att["message_id"] if isinstance(att, dict) else att[1]
                # Soft-delete the attachment
                self._db.execute(
                    "UPDATE msg_attachments SET deleted = 1 WHERE id = ?",
                    (att_id,),
                )
                affected_message_ids.add(msg_id)

            # 3. For each affected message, broadcast a WSS MESSAGE_UPDATE
            #    so clients re-render without the infected attachment.
            if affected_message_ids:
                self._broadcast_scan_infected(affected_message_ids, channel_id)

        except Exception as e:
            logger.error(f"Failed to handle infected file {file_id}: {e}")

    def _broadcast_scan_infected(
        self, message_ids: set, channel_id: Optional[int] = None
    ) -> None:
        """Broadcast MESSAGE_UPDATE for messages that had infected attachments removed."""
        try:
            import asyncio

            from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
            from src.core.events import build_message_update

            if not ws_is_setup():
                return

            dispatcher = get_dispatcher()

            async def _broadcast():
                # Resolve recipients and scope from channel_id. server_id is
                # resolved once here so the payload can carry the canonical
                # scope key (clients drop MESSAGE_UPDATE payloads whose
                # channel/server context they cannot verify).
                user_ids = []
                server_id = None
                if channel_id:
                    try:
                        import src.api as api_module

                        from src.core.events.gateway_emit import (
                            resolve_channel_event_recipients,
                        )

                        servers_mod = api_module.get_servers()
                        if servers_mod:
                            channel = servers_mod.get_channel(channel_id, 0)
                            if channel:
                                server_id = getattr(channel, "server_id", None)
                        # The raw ``get_member_user_ids`` projection is NOT an
                        # audience: it ignores ``channels.view``, so a message
                        # body (content) from a restricted/private channel was
                        # fanned out to every server member. Resolve through
                        # the shared, fail-closed channel-event resolver; it
                        # also handles DM/group conversations and private
                        # threads. An unresolvable audience yields no
                        # recipients instead of a server-wide leak.
                        user_ids = resolve_channel_event_recipients(
                            channel_id, guild_id=server_id
                        )
                    except Exception as e:
                        logger.warning(
                            f"Failed to resolve user_ids for channel {channel_id}: {e}"
                        )
                        user_ids = []

                if not user_ids:
                    return

                # Prefetch both row sets in bounded IN(...) chunks rather
                # than issuing two SELECTs per message (2N round trips).
                # Payloads are unchanged: a message with no row is skipped,
                # and only non-deleted attachments ride along with the update.
                msg_ids = list(message_ids)
                rows_by_id = {}
                atts_by_message = {}
                for start in range(0, len(msg_ids), _BROADCAST_QUERY_BATCH):
                    chunk = msg_ids[start : start + _BROADCAST_QUERY_BATCH]
                    placeholders = ",".join("?" for _ in chunk)
                    try:
                        for row in self._db.fetch_all(
                            f"SELECT * FROM msg_messages WHERE id IN ({placeholders})",
                            tuple(chunk),
                        ):
                            rows_by_id[row["id"]] = row
                        for att in self._db.fetch_all(
                            "SELECT * FROM msg_attachments "
                            f"WHERE message_id IN ({placeholders}) AND deleted = 0",
                            tuple(chunk),
                        ):
                            atts_by_message.setdefault(att["message_id"], []).append(
                                att
                            )
                    except Exception as e:
                        logger.warning(f"Failed to prefetch scan-infected rows: {e}")

                for msg_id in msg_ids:
                    row = rows_by_id.get(msg_id)
                    if not row:
                        continue
                    atts = atts_by_message.get(msg_id, ())
                    try:
                        event_data = {
                            "id": str(msg_id),
                            "content": row.get("content", ""),
                            "attachments": [
                                {
                                    "id": str(a["id"]),
                                    "filename": a["filename"],
                                    "content_type": a["content_type"],
                                    "size": a["size"],
                                    "url": a["url"],
                                }
                                for a in atts
                            ],
                        }

                        event = build_message_update(
                            event_data,
                            channel_id=channel_id,
                            server_id=server_id,
                        )
                        await dispatcher.dispatch_event(event, user_ids)
                    except Exception as e:
                        logger.warning(
                            f"Failed to broadcast scan-infected for msg {msg_id}: {e}"
                        )

            try:
                loop = asyncio.get_running_loop()
                loop.create_task(_broadcast())
            except RuntimeError:
                asyncio.run(_broadcast())

        except Exception as e:
            logger.warning(f"Failed to broadcast scan-infected events: {e}")
