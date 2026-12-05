"""
Timeout user action.

Temporarily restricts a user from sending messages.
"""

import time
from typing import Dict, Any, Optional

import utils.logger as logger
from src.core.security.hardening import HardeningViolation, bounded_int

from .base import BaseAction
from ..limits import MAX_DURATION_SECONDS
from ..models import ActionType, RuleAction, Violation


class TimeoutUserAction(BaseAction):
    """Action that times out a user."""

    action_type = ActionType.TIMEOUT_USER

    DEFAULT_DURATION = 300

    def execute(
        self,
        action: RuleAction,
        violation: Violation,
        context: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Timeout the user."""
        # SECURITY: duration is ultimately caller-supplied. Rule loading and
        # trigger_action bound it, but process_violation is a public entry
        # point that accepts RuleAction objects directly. Re-apply the same
        # bound here at the executor -- the last line of defence -- so no
        # path can produce an unbounded/negative timeout_until. Fail closed.
        if action.duration_seconds is None:
            duration = self.DEFAULT_DURATION
        else:
            try:
                duration = bounded_int(
                    action.duration_seconds,
                    "duration_seconds",
                    minimum=0,
                    maximum=MAX_DURATION_SECONDS,
                )
            except (HardeningViolation, ValueError, TypeError):
                logger.error("AutoMod timeout REFUSED: invalid duration_seconds")
                return False

        if not self._servers:
            logger.warning("Cannot timeout user: servers module not available")
            return False

        try:
            now = int(time.time() * 1000)
            timeout_until = now + (duration * 1000)

            reason = action.reason or f"Automod: {violation.rule_type.value} violation"

            self._servers.update_member(
                user_id=0,  # System
                server_id=violation.server_id,
                member_user_id=violation.user_id,
                timeout_until=timeout_until,
                timeout_reason=reason,
            )

            logger.debug(
                f"Timed out user {violation.user_id} in server {violation.server_id} "
                f"for {duration}s due to violation {violation.id}"
            )
            return True

        except Exception as e:
            logger.error(f"Failed to timeout user {violation.user_id}: {e}")
            return False

    def can_execute(
        self,
        action: RuleAction,
        violation: Violation,
        context: Optional[Dict[str, Any]] = None,
    ) -> tuple:
        """Check if user can be timed out."""
        if not violation.server_id:
            return False, "No server ID available"

        member = self._db.fetch_one(
            "SELECT * FROM srv_members WHERE server_id = ? AND user_id = ?",
            (violation.server_id, violation.user_id),
        )

        if not member:
            return False, "User is not a member of the server"

        server = self._db.fetch_one(
            "SELECT owner_id FROM srv_servers WHERE id = ?", (violation.server_id,)
        )

        # SECURITY: normally we don't allow moderating the owner,
        # but for AutoMod (system) we allow it if it's an automated action.
        # A MANUAL action (trigger_action) also asserts the system-context flag
        # for the other executors' raw-SQL fallbacks, so the flag alone cannot
        # distinguish "automod rule fired" from "moderator timed out the owner":
        # use the explicit manual marker to keep that escalation closed.
        is_system = bool(context and context.get("__system_context__"))
        is_manual = bool(context and context.get("__automod_manual__"))
        owner_id = server["owner_id"] if server else None
        # SECURITY: both ids are authoritative identities -- owner_id comes
        # from the srv_servers row, violation.user_id from the rule violation.
        # Loose ``==`` let a text/float encoded owner id ("5", 5.9) compare
        # unequal to the genuine int target, skipping this protected-target
        # rule and letting a manual automod action time out the server owner.
        # Fail closed when identity cannot be proven; type() (not isinstance)
        # also rejects bool, an int subclass. Mirrors ban.py/kick.py.
        if not is_system or is_manual:
            if type(owner_id) is not int or type(violation.user_id) is not int:
                return False, "Cannot verify server owner identity"
            if owner_id == violation.user_id:
                return False, "Cannot timeout server owner"

        return True, None
