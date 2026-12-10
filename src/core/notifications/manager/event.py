from typing import Any, Dict, Optional, cast

import utils.logger as logger
from src.core.base import SnowflakeID
from src.core.events.types import EventType


from .protocol import NotificationProtocol


def _as_scope_id(value: Any) -> Optional[int]:
    """Coerce one event-scope id; bools/NaN/garbage -> None (fail closed)."""
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


class EventMixin(NotificationProtocol):
    def _notification_recipient_live_authorized(
        self, user_id: SnowflakeID, event_type: Any, data: Dict[str, Any]
    ) -> bool:
        """Re-authorize one websocket notification recipient LIVE at delivery.

        A ``NOTIFICATION_CREATE`` frame carries the private content preview and
        its audience is a SNAPSHOT: the mention fan-out runs on the bounded
        background dispatcher, then hands the frame to the gateway's event loop
        as a scope-less event. A recipient can be kicked / lose ``channels.view``
        / lose a channel override between that snapshot and the actual socket
        send. The gateway's live dispatch gate cannot re-check a frame that has
        no channel scope (see ``test_notification_content_intent_gate``), so the
        re-check must happen here, at the notification fan-out delivery boundary.

        Only channel-scoped frames are re-checked: DM/group notifications carry
        no channel and are scoped to conversation participants when created.
        Fail closed -- an unwired or raising permission store withholds the
        frame, so a broken authority can never hand a private preview to a
        former member.
        """
        if (
            getattr(event_type, "value", event_type)
            != EventType.NOTIFICATION_CREATE.value
        ):
            return True
        if not isinstance(data, dict):
            logger.warning("Notification Create frame dropped: malformed payload")
            return False

        sid = _as_scope_id(data.get("server_id"))
        cid = _as_scope_id(data.get("channel_id"))
        if sid is None or cid is None:
            # DM / user-scoped frames have no channel to authorize here (the
            # same rule push delivery applies to DM notifications).
            return True

        servers = getattr(self, "_servers", None)
        has_permission = getattr(servers, "has_permission", None)
        if not callable(has_permission):
            logger.warning(
                "Notification Create frame withheld for channel-scoped "
                "recipient: no channel permission authority available"
            )
            return False
        try:
            if bool(has_permission(user_id, sid, "channels.view", cid)):
                return True
        except Exception as e:
            logger.debug(
                f"Notification recipient access check failed for {user_id}: {e}"
            )
            return False
        logger.debug(
            f"Suppressing notification frame for {user_id}: no live "
            f"channels.view on channel {cid}"
        )
        return False

    def _dispatch_notification_events_bulk(self, entries) -> None:
        """Dispatch many notification frames, resolving live access in bulk.

        ``entries`` is an iterable of ``(user_id, event_type, data)`` triples
        — the exact arguments :meth:`_dispatch_notification_event` would take
        one recipient at a time. A mention fan-out hands this one frame per
        recipient, and the old loop re-ran the live ``channels.view`` re-check
        (a full owner/member/role/override permission walk) once per
        recipient, so an @everyone ping paid N permission resolutions for the
        single (server, channel) scope every frame shares.

        Channel-scoped ``NOTIFICATION_CREATE`` entries are grouped by
        ``(server_id, channel_id)`` and each group is resolved with ONE
        ``get_channel_view_user_ids`` call — the same set-based resolver the
        creator's recipient filter already uses, with documented verdict
        parity and fail-closed omission. A raising bulk resolver withholds
        the whole group, exactly as a raising per-user check withheld each
        frame. Authorities without the bulk API keep the exact per-user gate
        above via :meth:`_notification_recipient_live_authorized`, so no
        verdict is widened on the fallback path. DM/scope-less and
        non-CREATE entries keep their existing pass-through classification,
        malformed CREATE payloads are dropped, and dispatch order and
        per-entry failure isolation match the single-entry path.
        """
        materialized = []
        for entry in entries or []:
            try:
                user_id, event_type, data = entry
            except (TypeError, ValueError):
                # Not a (user, type, data) triple: fail closed, never dispatch.
                logger.debug("Notification bulk entry dropped: malformed entry")
                continue
            materialized.append((user_id, event_type, data))
        if not materialized:
            return

        create_value = EventType.NOTIFICATION_CREATE.value
        authorized = [True] * len(materialized)
        groups: Dict = {}
        for index, (user_id, event_type, data) in enumerate(materialized):
            if getattr(event_type, "value", event_type) != create_value:
                continue
            if not isinstance(data, dict):
                logger.warning("Notification Create frame dropped: malformed payload")
                authorized[index] = False
                continue
            sid = _as_scope_id(data.get("server_id"))
            cid = _as_scope_id(data.get("channel_id"))
            if sid is None or cid is None:
                continue
            groups.setdefault((sid, cid), []).append(index)

        if groups:
            servers = getattr(self, "_servers", None)
            get_viewers = (
                getattr(servers, "get_channel_view_user_ids", None) if servers else None
            )
            for (sid, cid), indices in groups.items():
                if not callable(get_viewers):
                    for index in indices:
                        uid, etype, edata = materialized[index]
                        authorized[index] = (
                            self._notification_recipient_live_authorized(
                                uid, etype, edata
                            )
                        )
                    continue
                # Only genuine integer recipient ids enter the bulk query;
                # a bool/str recipient could otherwise be int-laundered onto
                # another principal's verdict. Such entries stay denied.
                bulk_ids = []
                seen = set()
                for index in indices:
                    uid = materialized[index][0]
                    if (
                        isinstance(uid, int)
                        and not isinstance(uid, bool)
                        and uid not in seen
                    ):
                        seen.add(uid)
                        bulk_ids.append(uid)
                allowed = set()
                if bulk_ids:
                    try:
                        raw = get_viewers(list(bulk_ids), sid, cid)
                        allowed = {
                            uid
                            for uid in cast(Any, raw)
                            if isinstance(uid, int) and not isinstance(uid, bool)
                        }
                    except Exception as e:
                        logger.debug(
                            "Bulk notification live-view resolution failed "
                            f"for channel {cid} (fail closed): {e}"
                        )
                        allowed = set()
                for index in indices:
                    uid = materialized[index][0]
                    ok = (
                        isinstance(uid, int)
                        and not isinstance(uid, bool)
                        and uid in allowed
                    )
                    authorized[index] = ok
                    if not ok:
                        logger.debug(
                            f"Suppressing notification frame for {uid}: no live "
                            f"channels.view on channel {cid}"
                        )

        authorized_entries = [
            entry for entry, ok in zip(materialized, authorized) if ok
        ]
        if not authorized_entries:
            return

        try:
            from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
            from src.core.events.models import Event

            if not ws_is_setup():
                return
            dispatcher = get_dispatcher()
        except Exception as e:
            for user_id, event_type, _data in authorized_entries:
                logger.warning(
                    f"Failed to dispatch notification event {event_type} "
                    f"for user {user_id}: {e}"
                )
            return

        for user_id, event_type, data in authorized_entries:
            try:
                event = Event(event_type=event_type, data=data)
                dispatcher.on_event(event, [user_id])
            except Exception as e:
                logger.warning(
                    f"Failed to dispatch notification event {event_type} "
                    f"for user {user_id}: {e}"
                )

    def _dispatch_notification_event(
        self, user_id: SnowflakeID, event_type: EventType, data: Dict[str, Any]
    ):
        # SECURITY: do not hand a private content preview to a snapshot
        # recipient who has since lost live access to its channel. Fail closed.
        if not self._notification_recipient_live_authorized(user_id, event_type, data):
            return
        try:
            from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
            from src.core.events.models import Event

            if ws_is_setup():
                dispatcher = get_dispatcher()
                event = Event(
                    event_type=event_type,
                    data=data,
                )
                dispatcher.on_event(event, [user_id])
        except Exception as e:
            logger.warning(
                f"Failed to dispatch notification event {event_type} for user {user_id}: {e}"
            )
