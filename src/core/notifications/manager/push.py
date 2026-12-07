from ..models import Notification, PushPayload, MentionType


from typing import Any, Dict, Optional, cast

import utils.logger as logger
from src.core.events.snowflakes import stringify_snowflake_ids

from .helpers import sanitize_push_title_text
from .protocol import NotificationProtocol


# Bound the IN clauses used to resolve a whole push batch at once. One bind
# variable per notification would cross SQLite's variable cap for a large
# @everyone fan-out; this is the same chunk size the notification settings
# bulk lookups use.
_PUSH_BULK_CHUNK_SIZE = 500


def _push_id_chunks(ids):
    for start in range(0, len(ids), _PUSH_BULK_CHUNK_SIZE):
        yield ids[start : start + _PUSH_BULK_CHUNK_SIZE]


# Push-token at-rest cryptography.
#
# SECURITY: FCM and APNs device tokens MUST NOT be stored in
# plaintext at rest. A database compromise with plaintext tokens
# gives an attacker everything they need to push arbitrary
# notifications (including phishing content with embedded URLs) to
# every active user. We wrap tokens in an envelope that is encrypted
# with the application's existing Plexichat encryption layer (the
# same keyring-derived key that protects other sensitive blobs)
# before they hit the row, and unwrap on read.
#
# The envelope format is intentionally ASCII-safe (base64) so the
# column type can be TEXT without a schema migration:
#
#     ENC:v1:<base64(nonce|ciphertext|tag)>
#
# This matches the format used elsewhere in the codebase (see
# ``Keyring.wrap`` for the matching producer).
try:
    from src.utils.encryption import (
        encrypt_data as _push_encrypt_data,
        decrypt_data as _push_decrypt_data,
    )
except ImportError:  # pragma: no cover
    _push_encrypt_data = None
    _push_decrypt_data = None


def encrypt_push_token(token: str) -> str:
    """Encrypt a push token for at-rest storage.

    Returns the original token unchanged if the encryption layer is
    unavailable AND ``PLEXICHAT_REQUIRE_FAIL_CLOSED`` is set, in
    which case this raises — never silently downgrade.
    """
    if not token:
        return token
    if _push_encrypt_data is None:
        import os as _push_os

        if _push_os.environ.get("PLEXICHAT_REQUIRE_FAIL_CLOSED", "") not in ("", "0"):
            raise RuntimeError(
                "push-token encryption unavailable and fail-closed "
                "mode is required; refusing to store plaintext token."
            )
        # Permissions-aware fallback: log loud but proceed under
        # developer/test builds that haven't initialized
        # encryption. Production operators MUST see this in their
        # logs and remediate.
        import utils.logger as _push_logger

        _push_logger.critical(
            "push-token stored in plaintext because the "
            "encryption module is unavailable."
        )
        return f"PLAIN:{token}"
    return _push_encrypt_data(token, context="push_token")


def decrypt_push_token(stored: str) -> str:
    """Reverse of :func:`encrypt_push_token`.

    Backwards compatibility: rows written before this hardening
    landed may be PLANE TEXT. Older Plexichat deployments stored FCM /
    APNs tokens as a freeform string column with no envelope. New
    rows are written via ``encrypt_push_token`` and start with
    ``ENC:`` (the canonical envelope). On read we accept three
    formats:
        1. ``PLAIN:<token>`` — explicit degraded-mode marker.
        2. ``ENC:v1:...`` — encrypted.
        3. Anything else — treated as legacy plaintext and a
           loud warning is logged so the operator sees it. The token
           is still returned so existing functionality keeps working
           until the next migration cycle scrubs these rows.
    """
    if not stored:
        return stored
    if stored.startswith("ENC:") or stored.startswith("enc:"):
        if _push_decrypt_data is None:
            raise RuntimeError(
                "push-token decryption unavailable; refusing to handle encrypted token."
            )
        return _push_decrypt_data(stored, context="push_token")
    if stored.startswith("PLAIN:"):
        import utils.logger as _push_logger

        _push_logger.warning(
            "Decrypting a plaintext-tagged push token; the "
            "operator should re-run without PLEXICHAT_REQUIRE_FAIL_CLOSED."
        )
        return stored[len("PLAIN:") :]
    # Legacy plaintext row that was written before the encryption
    # helper existed. Return as-is but warn loudly so the operator
    # knows the row is overdue for migration.
    import utils.logger as _push_logger

    _push_logger.warning(
        "push-token row lacked ENC:v1: envelope; treating as legacy "
        "plaintext. Run the push-token migration step ASAP to "
        "re-envelope this row."
    )
    return stored


class PushMixin(NotificationProtocol):
    # Upper bound on devices fanned out per notification batch so a single
    # @everyone mention in a huge server cannot stall the delivery worker.
    PUSH_DELIVERY_BATCH_LIMIT = 100

    def _get_push_manager(self):
        """Return the initialized push module manager, or None.

        Fail-open: when the push module was never set up (tests, embedded
        deployments, push disabled) notification creation proceeds without
        device delivery.
        """
        try:
            from src.core import push as push_module

            if (
                getattr(push_module, "_setup_complete", False)
                and push_module._manager is not None
            ):
                return push_module._manager
        except Exception as e:
            logger.debug(f"Push module unavailable for delivery: {e}")
        return None

    def deliver_push_notifications(self, notifications) -> int:
        """Best-effort mobile/web push delivery for created notifications.

        Enrichment (author name + unread badge) used to be resolved inside
        ``prepare_push_payload`` once per notification: a batch of N rows cost
        2N reads. Resolve those two lookups once for the whole batch instead,
        keyed strictly by the ids present in it. Every failure below is still
        logged and never raised — push must not affect the message-send path.
        """
        manager = self._get_push_manager()
        if manager is None:
            return 0

        batch = [
            n
            for n in list(notifications)[: self.PUSH_DELIVERY_BATCH_LIMIT]
            if n is not None
        ]
        if not batch:
            return 0

        # SECURITY: this batch is a SNAPSHOT of notifications created
        # earlier -- the fan-out and the device-delivery job both run on
        # the bounded background dispatcher. A recipient can lose
        # channels.view (kick, role revoke, channel override) between
        # creation and delivery, and the push payload carries the private
        # content preview. Re-authorize every channel-scoped recipient
        # LIVE at the delivery boundary. Fail closed: with no permission
        # authority an unverifiable audience gets no device push.
        batch = self._filter_push_recipients_by_live_access(batch)
        if not batch:
            return 0

        sender_names = self._get_push_sender_names(n.author_id for n in batch)
        unread_mentions = self._get_push_unread_mention_counts(n.user_id for n in batch)

        # Device-token lookup N+1: ``send_push`` used to issue one
        # ``SELECT * FROM push_tokens WHERE user_id = ?`` per recipient, so
        # a role/@everyone fan-out paid up to PUSH_DELIVERY_BATCH_LIMIT
        # identical reads. Hydrate the whole batch with one bounded IN
        # pass keyed strictly by recipient id, then hand each user only
        # their own devices. A manager without the bulk API, or a failed
        # prefetch, keeps the exact per-user fallback so no push is lost.
        tokens_by_user: dict = {}
        bulk_tokens = getattr(manager, "get_user_tokens_bulk", None)
        if callable(bulk_tokens):
            try:
                tokens_by_user = cast(
                    Dict[Any, Any], bulk_tokens([n.user_id for n in batch]) or {}
                )
            except Exception as e:
                logger.debug(f"Bulk push-token hydration failed: {e}")
                tokens_by_user = {}

        sent = 0
        for notification in batch:
            try:
                payload = self._build_push_payload(
                    notification,
                    sender_name=sender_names.get(notification.author_id, "Someone"),
                    badge_count=unread_mentions.get(notification.user_id, 0),
                )
                if payload is None:
                    continue
                sent += manager.send_push(
                    user_id=payload.user_id,
                    title=payload.title,
                    body=payload.body,
                    data=dict(payload.data or {}),
                    badge=payload.badge_count,
                    sound=payload.sound,
                    priority=payload.priority,
                    tokens=tokens_by_user.get(notification.user_id),
                )
            except Exception as e:
                logger.warning(
                    f"Push delivery failed for notification "
                    f"{getattr(notification, 'id', '?')}: {e}"
                )
        return sent

    def _filter_push_recipients_by_live_access(self, notifications):
        """Drop recipients who no longer may view their notification channel.

        Only channel-scoped notifications (both ``server_id`` and
        ``channel_id`` present) are re-checked; DM/group notifications are
        already scoped to conversation participants when created and carry
        no channel to authorize against. A recipient whose ``channels.view``
        check raises is excluded (fail closed), so a broken permission
        store can never silently grant a device push carrying a preview.
        """
        scoped = [
            n
            for n in notifications
            if getattr(n, "server_id", None) is not None
            and getattr(n, "channel_id", None) is not None
        ]
        if not scoped:
            return notifications

        servers = getattr(self, "_servers", None)
        has_permission = getattr(servers, "has_permission", None)
        if not callable(has_permission):
            logger.warning(
                "Push delivery skipped for channel-scoped notifications: "
                "no channel permission authority available"
            )
            return []

        # Live re-check N+1: a role/@everyone fan-out hands this filter up to
        # PUSH_DELIVERY_BATCH_LIMIT notifications, and the loop below asked
        # ``has_permission`` once per recipient -- on a cold permission
        # snapshot each call re-reads the owner, member, role and override
        # rows. The servers module already exposes a set-based resolver with
        # documented verdict parity (the same helper the notification create
        # and websocket fan-outs use), so group the scoped rows by
        # (server, channel) and resolve each group in ONE bounded pass. A
        # recipient whose verdict cannot be resolved stays excluded, exactly
        # as the per-user fail-closed rule did.
        bulk_view = getattr(servers, "get_channel_view_user_ids", None)
        allowed_flags = [False] * len(notifications)
        if callable(bulk_view):
            groups: Dict[Any, list] = {}
            for index, n in enumerate(notifications):
                sid = getattr(n, "server_id", None)
                cid = getattr(n, "channel_id", None)
                if sid is None or cid is None:
                    allowed_flags[index] = True
                    continue
                groups.setdefault((sid, cid), []).append((index, n))

            for (sid, cid), entries in groups.items():
                # Only genuine integer ids enter the bulk query; a bool/str
                # recipient could be int-laundered onto another principal's
                # verdict, so such an entry stays denied.
                candidate_ids = []
                seen_ids = set()
                for _index, n in entries:
                    uid = n.user_id
                    if (
                        isinstance(uid, int)
                        and not isinstance(uid, bool)
                        and uid not in seen_ids
                    ):
                        seen_ids.add(uid)
                        candidate_ids.append(uid)
                permitted = set()
                if candidate_ids:
                    try:
                        raw = bulk_view(candidate_ids, sid, cid)
                        permitted = {
                            uid
                            for uid in cast(Any, raw)
                            if isinstance(uid, int) and not isinstance(uid, bool)
                        }
                    except Exception as e:
                        # Fail closed for the whole group: without an
                        # authoritative answer none of its recipients is
                        # proven to still hold channels.view.
                        logger.debug(
                            "Batched push recipient access check failed for "
                            f"channel {cid} (failing closed): {e}"
                        )
                        permitted = set()
                for index, n in entries:
                    uid = n.user_id
                    if (
                        isinstance(uid, int)
                        and not isinstance(uid, bool)
                        and uid in permitted
                    ):
                        allowed_flags[index] = True
                    else:
                        logger.debug(
                            f"Suppressing push for {uid}: no live "
                            f"channels.view on channel {cid}"
                        )
        else:
            # Legacy/stub authority without the bulk API: keep the exact
            # per-recipient gate.
            for index, n in enumerate(notifications):
                sid = getattr(n, "server_id", None)
                cid = getattr(n, "channel_id", None)
                if sid is None or cid is None:
                    allowed_flags[index] = True
                    continue
                try:
                    allowed_flags[index] = bool(
                        has_permission(n.user_id, sid, "channels.view", cid)
                    )
                except Exception as e:
                    logger.debug(
                        f"Push recipient access check failed for "
                        f"{getattr(n, 'user_id', '?')}: {e}"
                    )

        return [n for index, n in enumerate(notifications) if allowed_flags[index]]

    def _get_push_sender_names(self, author_ids) -> dict:
        """Resolve author display names for a batch in bounded IN reads."""
        names = {}
        ids = list(dict.fromkeys(a for a in author_ids if a is not None))
        for chunk in _push_id_chunks(ids):
            placeholders = ",".join(["?"] * len(chunk))
            rows = self._db.fetch_all(
                f"SELECT id, username FROM auth_users WHERE id IN ({placeholders})",
                tuple(chunk),
            )
            for row in rows or []:
                names[row["id"]] = row["username"]
        return names

    def _get_push_unread_mention_counts(self, user_ids) -> dict:
        """Resolve unread mention badges for a batch in bounded IN reads.

        Grouping by ``user_id`` keeps every badge user-scoped and derived from
        exactly the same read-state counters the single-item path uses, so a
        batched payload cannot pick up another user's badge.
        """
        counts = {}
        ids = list(dict.fromkeys(u for u in user_ids if u is not None))
        for chunk in _push_id_chunks(ids):
            placeholders = ",".join(["?"] * len(chunk))
            rows = self._db.fetch_all(
                "SELECT user_id, COALESCE(SUM(mention_count), 0) AS mentions "
                f"FROM notif_unread WHERE user_id IN ({placeholders}) GROUP BY user_id",
                tuple(chunk),
            )
            for row in rows or []:
                counts[row["user_id"]] = row["mentions"]
        return counts

    def _deliver_push_safely(self, notifications) -> None:
        try:
            self.deliver_push_notifications(notifications)
        except Exception as e:
            logger.warning(f"Push delivery worker failed: {e}")

    def _queue_push_delivery(self, notifications) -> None:
        """Schedule push delivery onto the shared bounded background queue.

        A single long-lived consumer thread drains pending batches (see
        ``notifications.background``), so bursts of notifications can never
        spawn unbounded threads. No-op unless the push module is
        initialized, so tests and deployments without push never enqueue.
        """
        if not notifications:
            return
        if self._get_push_manager() is None:
            return
        try:
            from ..background import (
                get_notification_dispatcher,
                is_sync_notification_dispatch,
            )

            batch = list(notifications)[: self.PUSH_DELIVERY_BATCH_LIMIT]

            def _deliver_batch():
                self._deliver_push_safely(batch)

            if is_sync_notification_dispatch():
                _deliver_batch()
                return
            # De-dupe by the exact notification set: repeated scheduling of the
            # same batch must not enqueue duplicate push deliveries.
            batch_key = (
                "push-batch",
                tuple(sorted(str(getattr(n, "id", "")) for n in batch)),
            )
            if not get_notification_dispatcher().submit(_deliver_batch, key=batch_key):
                logger.debug(
                    "Notification dispatch queue full or duplicate; dropped "
                    f"push batch of {len(batch)} notification(s)"
                )
        except Exception as e:
            logger.debug(f"Failed to schedule push delivery: {e}")

    def shutdown_push_delivery(self, timeout: Optional[float] = None) -> None:
        """Flush queued push batches and join the consumer thread."""
        try:
            from ..background import (
                SHUTDOWN_DRAIN_TIMEOUT,
                get_notification_dispatcher,
            )

            get_notification_dispatcher().drain(
                SHUTDOWN_DRAIN_TIMEOUT if timeout is None else timeout
            )
        except Exception as e:
            logger.debug(f"Push delivery shutdown drain failed: {e}")

    def prepare_push_payload(self, notification: Notification) -> PushPayload:
        """Build one payload, resolving its enrichment with scoped lookups.

        Direct callers keep the historical two-read behaviour. Batch delivery
        uses :meth:`_build_push_payload` with preloaded values instead so it
        does not pay those reads once per notification.
        """
        sender_names = self._get_push_sender_names([notification.author_id])
        unread_mentions = self._get_push_unread_mention_counts([notification.user_id])
        return self._build_push_payload(
            notification,
            sender_name=sender_names.get(notification.author_id, "Someone"),
            badge_count=unread_mentions.get(notification.user_id, 0),
        )

    def _build_push_payload(
        self, notification: Notification, *, sender_name: str, badge_count: int
    ) -> PushPayload:
        # Names are not markup. Bot usernames are derived from application
        # titles (which permit markdown punctuation) and are inserted into
        # auth_users without validate_username(), so a hostile name can reach
        # this title verbatim. Fail closed: strip control/format characters
        # and the characters that build inline links or HTML tags before any
        # interpolation, for both the batched and single-item paths.
        sender_name = sanitize_push_title_text(sender_name) or "Someone"
        if notification.mention_type == MentionType.USER:
            title = f"{sender_name} mentioned you"
        elif notification.mention_type == MentionType.ROLE:
            title = f"{sender_name} mentioned your role"
        elif notification.mention_type == MentionType.EVERYONE:
            title = f"{sender_name} mentioned @everyone"
        elif notification.mention_type == MentionType.HERE:
            title = f"{sender_name} mentioned @here"
        else:
            title = f"New mention from {sender_name}"

        # Ids must cross to the device as decimal strings. FCM and APNs
        # coerce ``data`` values with ``str(...)``, but the Web Push path
        # ``json.dumps`` the dict verbatim, so a numeric snowflake would be
        # handed to a browser service worker as a JSON number and rounded
        # past 2**53 — addressing the wrong message/channel when the
        # notification is tapped. Stringify centrally so every platform
        # agrees; ``mention_type`` is left as its string value.
        return PushPayload(
            user_id=notification.user_id,
            title=title,
            body=notification.content_preview,
            data=stringify_snowflake_ids(
                {
                    "notification_id": notification.id,
                    "message_id": notification.message_id,
                    "conversation_id": notification.conversation_id,
                    "server_id": notification.server_id,
                    "channel_id": notification.channel_id,
                    "thread_id": notification.thread_id,
                    "mention_type": notification.mention_type.value,
                }
            ),
            badge_count=badge_count,
            sound="default",
            priority="high",
        )
