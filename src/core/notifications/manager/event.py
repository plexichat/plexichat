from typing import Any, Dict, Optional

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

    def _dispatch_notification_event(
        self, user_id: SnowflakeID, event_type: EventType, data: Dict[str, Any]
    ):
        # SECURITY: do not hand a private content preview to a snapshot
        # recipient who has since lost live access to its channel. Fail closed.
        if not self._notification_recipient_live_authorized(
            user_id, event_type, data
        ):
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
