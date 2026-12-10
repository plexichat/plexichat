import json
from typing import Optional, List, Dict, Any

from src.core.security.hardening import HardeningViolation, bounded_int
from ..limits import MAX_DURATION_SECONDS, MAX_RULES_PER_SERVER, bounded_reason

import utils.logger as logger
from src.core.base import SnowflakeID
from ..models import (
    Rule,
    RuleType,
    RuleAction,
    coerce_action_type,
    coerce_rule_type,
)
from ..exceptions import (
    RuleNotFoundError,
    RuleValidationError,
)
from .converters import row_to_rule
from .protocol import AutoModProtocol


def _parse_action(action_data: Any) -> RuleAction:
    """Build a RuleAction after checking its shape and action-type allowlist.

    ``actions`` is caller-supplied (an admin route deserialises it straight
    from JSON). A non-dict entry used to raise ``AttributeError`` from
    ``.get()`` and an unknown action type used to reach ``ActionType(...)``;
    both are now rejected here with one consistent validation error.
    """
    if not isinstance(action_data, dict):
        raise RuleValidationError("Each action must be an object")
    action_type_str = action_data.get("action_type", action_data.get("type"))
    try:
        action_type = coerce_action_type(action_type_str)
    except ValueError:
        raise RuleValidationError(f"Invalid action type: {action_type_str!r}") from None
    try:
        reason = bounded_reason(action_data.get("reason"), "action reason")
        raw_duration = action_data.get("duration_seconds")
        duration = (
            None
            if raw_duration is None
            else bounded_int(
                raw_duration,
                "duration_seconds",
                minimum=0,
                maximum=MAX_DURATION_SECONDS,
            )
        )
    except (HardeningViolation, ValueError) as exc:
        raise RuleValidationError(f"Invalid action parameters: {exc}") from None
    return RuleAction(
        action_type=action_type,
        duration_seconds=duration,
        reason=reason,
        notify_user=action_data.get("notify_user", True),
        metadata=action_data.get("metadata", {}),
    )


class RuleOpsMixin(AutoModProtocol):
    def create_rule(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        name: str,
        rule_type: RuleType,
        rule_config: Dict[str, Any],
        actions: List[Dict[str, Any]],
        applied_roles: Optional[List[SnowflakeID]] = None,
        exempt_roles: Optional[List[SnowflakeID]] = None,
        exempt_channels: Optional[List[SnowflakeID]] = None,
        priority: int = 0,
        check_all: bool = False,
        _silent: bool = False,
        _skip_authz: bool = False,
    ) -> Rule:
        if not name or not name.strip():
            raise RuleValidationError("Rule name is required")

        if not isinstance(actions, (list, tuple)) or not actions:
            raise RuleValidationError("At least one action is required")

        if not _skip_authz:
            self._authorize_automod_mutation(server_id, user_id)

        # Validate the rule type against the allowlist *before* using it as a
        # dict key. A raw string from an API body previously skipped config
        # validation when it was not in RULE_CLASSES, then failed on
        # ``rule_type.value`` while serialising the INSERT.
        try:
            rule_type = coerce_rule_type(rule_type)
        except ValueError:
            raise RuleValidationError(f"Invalid rule type: {rule_type!r}") from None

        rule_class = self.RULE_CLASSES.get(rule_type)
        if rule_class:
            valid, issues = rule_class.validate_config(rule_config)
            if not valid:
                raise RuleValidationError("Invalid rule configuration", issues)

        parsed_actions = [_parse_action(action_data) for action_data in actions]

        now = self._get_timestamp()
        rule_id = self._generate_id()

        actions_json = json.dumps(
            [
                {
                    "action_type": a.action_type.value,
                    "duration_seconds": a.duration_seconds,
                    "reason": a.reason,
                    "notify_user": a.notify_user,
                    "metadata": a.metadata,
                }
                for a in parsed_actions
            ]
        )

        # Enforce the per-server ceiling inside the write itself: the count and
        # the insert share one statement, so concurrent create calls cannot both
        # observe a free slot. Both the server route and the admin route funnel
        # through this method, so neither can bypass the cap.
        result = self._db.execute(
            """INSERT INTO automod_rules
               (id, server_id, name, rule_type, enabled, config, actions,
                applied_roles, exempt_roles, exempt_channels, priority, check_all, created_at, updated_at, created_by)
               SELECT ?, ?, ?, ?, CAST(? AS INTEGER), ?, ?, ?, ?, ?, CAST(? AS INTEGER), CAST(? AS INTEGER), ?, ?, ?
               WHERE (SELECT COUNT(*) FROM automod_rules WHERE server_id = ?) < ?""",
            (
                rule_id,
                server_id,
                name,
                rule_type.value,
                1,
                json.dumps(rule_config),
                actions_json,
                json.dumps(applied_roles or []),
                json.dumps(exempt_roles or []),
                json.dumps(exempt_channels or []),
                priority,
                1 if check_all else 0,
                now,
                now,
                user_id,
                server_id,
                MAX_RULES_PER_SERVER,
            ),
        )
        rowcount = getattr(result, "rowcount", None)
        if rowcount is not None and rowcount == 0:
            raise RuleValidationError(
                f"This server already has the maximum of {MAX_RULES_PER_SERVER} automod rules"
            )

        if not _silent:
            logger.debug(f"Created automod rule {rule_id} for server {server_id}")

        result = self.get_rule(rule_id)
        if result is None:
            raise RuleNotFoundError("Rule not found after create")
        return result

    def get_rule(self, rule_id: SnowflakeID) -> Optional[Rule]:
        row = self._db.fetch_one("SELECT * FROM automod_rules WHERE id = ?", (rule_id,))

        if not row:
            return None

        return row_to_rule(row)

    def update_rule(
        self,
        user_id: SnowflakeID,
        rule_id: SnowflakeID,
        name: Optional[str] = None,
        rule_config: Optional[Dict[str, Any]] = None,
        actions: Optional[List[Dict[str, Any]]] = None,
        applied_roles: Optional[List[SnowflakeID]] = None,
        exempt_roles: Optional[List[SnowflakeID]] = None,
        exempt_channels: Optional[List[SnowflakeID]] = None,
        priority: Optional[int] = None,
        check_all: Optional[bool] = None,
        _skip_authz: bool = False,
    ) -> Rule:
        rule = self.get_rule(rule_id)
        if not rule:
            raise RuleNotFoundError("Rule not found")

        if not _skip_authz:
            self._authorize_automod_mutation(rule.server_id, user_id)

        updates = []
        params = []

        if name is not None:
            updates.append("name = ?")
            params.append(name)

        if rule_config is not None:
            rule_class = self.RULE_CLASSES.get(rule.rule_type)
            if rule_class:
                valid, issues = rule_class.validate_config(rule_config)
                if not valid:
                    raise RuleValidationError("Invalid rule configuration", issues)
            updates.append("config = ?")
            params.append(json.dumps(rule_config))

        if actions is not None:
            if not isinstance(actions, (list, tuple)):
                raise RuleValidationError("actions must be a list")
            # Same allowlist as create_rule: an unknown action type is
            # rejected here instead of being persisted into a config that
            # row_to_rule() will later refuse to load.
            parsed_actions = []
            for action_data in actions:
                action = _parse_action(action_data)
                parsed_actions.append(
                    {
                        "action_type": action.action_type.value,
                        "duration_seconds": action.duration_seconds,
                        "reason": action.reason,
                        "notify_user": action.notify_user,
                        "metadata": action.metadata,
                    }
                )
            if not parsed_actions:
                raise RuleValidationError("At least one action is required")
            updates.append("actions = ?")
            params.append(json.dumps(parsed_actions))

        if applied_roles is not None:
            updates.append("applied_roles = ?")
            params.append(json.dumps(applied_roles))

        if exempt_roles is not None:
            updates.append("exempt_roles = ?")
            params.append(json.dumps(exempt_roles))

        if exempt_channels is not None:
            updates.append("exempt_channels = ?")
            params.append(json.dumps(exempt_channels))

        if priority is not None:
            updates.append("priority = CAST(? AS INTEGER)")
            params.append(priority)

        if check_all is not None:
            updates.append("check_all = CAST(? AS INTEGER)")
            params.append(1 if check_all else 0)

        if updates:
            updates.append("updated_at = CAST(? AS BIGINT)")
            params.append(self._get_timestamp())
            params.append(rule_id)

            self._db.execute(
                f"UPDATE automod_rules SET {', '.join(updates)} WHERE id = ?",
                tuple(params),
            )

        result = self.get_rule(rule_id)
        if result is None:
            raise RuleNotFoundError("Rule not found after update")
        return result

    def delete_rule(
        self, user_id: SnowflakeID, rule_id: SnowflakeID, _skip_authz: bool = False
    ) -> bool:
        rule = self.get_rule(rule_id)
        if not rule:
            raise RuleNotFoundError("Rule not found")

        if not _skip_authz:
            self._authorize_automod_mutation(rule.server_id, user_id)

        self._db.execute("DELETE FROM automod_rules WHERE id = ?", (rule_id,))
        self._db.execute("DELETE FROM automod_exemptions WHERE rule_id = ?", (rule_id,))

        logger.debug(f"Deleted automod rule {rule_id}")
        return True

    def get_server_rules(self, server_id: SnowflakeID) -> List[Rule]:
        result = self._get_server_rules(server_id, enabled_only=False)
        return result

    def _get_server_rules(
        self,
        server_id: SnowflakeID,
        enabled_only: bool = False,
        rule_scope: str = "all",
    ) -> List[Rule]:
        query = "SELECT * FROM automod_rules WHERE server_id = ?"
        params = [server_id]

        if enabled_only:
            query += " AND enabled = 1"

        query += " ORDER BY priority DESC"

        rows = self._db.fetch_all(query, tuple(params))
        if rule_scope in ("fast", "ai"):
            # The synchronous pre-send pass only runs non-AI rules and the
            # asynchronous AI pass only runs AI rules, yet both mapped EVERY
            # enabled row (five JSON column decodes each) and discarded half
            # of the models afterwards. Every message therefore paid two
            # full row-mapping passes for one rule set. Filter the rows with
            # the same coerced type the post-parse filter used, so an
            # unknown stored type still fails exactly where it did before.
            want_ai = rule_scope == "ai"
            rows = [
                row
                for row in rows
                if (coerce_rule_type(row["rule_type"]) is RuleType.AI_MODERATION)
                == want_ai
            ]
        return [row_to_rule(row) for row in rows]

    def set_rule_enabled(
        self,
        user_id: SnowflakeID,
        rule_id: SnowflakeID,
        enabled: bool,
        _skip_authz: bool = False,
    ) -> Rule:
        rule = self.get_rule(rule_id)
        if not rule:
            raise RuleNotFoundError("Rule not found")

        if not _skip_authz:
            self._authorize_automod_mutation(rule.server_id, user_id)

        self._db.execute(
            "UPDATE automod_rules SET enabled = CAST(? AS INTEGER), updated_at = CAST(? AS BIGINT) WHERE id = ?",
            (1 if enabled else 0, self._get_timestamp(), rule_id),
        )

        result = self.get_rule(rule_id)
        if result is None:
            raise RuleNotFoundError("Rule not found after enable-state update")
        return result

    def ensure_default_rules(
        self, server_id: SnowflakeID, user_id: SnowflakeID
    ) -> None:
        existing = self._get_server_rules(server_id)
        if existing:
            return

        rules_created = 0

        self.create_rule(
            user_id=user_id,
            server_id=server_id,
            name="Anti-Spam",
            rule_type=RuleType.MESSAGE_SPAM,
            rule_config={
                "max_messages": 5,
                "window_seconds": 10,
                "duplicate_threshold": 3,
                "similarity_threshold": 0.9,
            },
            actions=[
                {"type": "delete_message"},
                {"type": "alert_moderators", "reason": "Automated spam detection"},
            ],
            priority=100,
            _silent=True,
        )
        rules_created += 1

        self.create_rule(
            user_id=user_id,
            server_id=server_id,
            name="Hate Speech Filter (Keywords)",
            rule_type=RuleType.KEYWORD,
            rule_config={
                "keywords": ["nigger", "faggot", "kike", "chink", "retard", "paki"],
                "whole_word": True,
                "case_sensitive": False,
            },
            actions=[
                {"type": "delete_message"},
                {
                    "type": "timeout_user",
                    "duration_seconds": 3600,
                    "reason": "Hate speech is not allowed",
                },
            ],
            priority=200,
            _silent=True,
        )
        rules_created += 1

        self.create_rule(
            user_id=user_id,
            server_id=server_id,
            name="Hate Speech Filter (Regex)",
            rule_type=RuleType.REGEX,
            rule_config={
                "patterns": [
                    {
                        "name": "Slur Obfuscation",
                        "pattern": r"n[i1l][gq]{2}[e3]r|f[a@][gq]{2}[o0]t|k[i1]k[e3]|ch[i1]nk",
                        "case_sensitive": False,
                        "severity": "critical",
                    }
                ]
            },
            actions=[
                {"type": "delete_message"},
                {
                    "type": "timeout_user",
                    "duration_seconds": 3600,
                    "reason": "Hate speech obfuscation is not allowed",
                },
            ],
            priority=210,
            _silent=True,
        )
        rules_created += 1

        logger.debug(
            "Created %d default automod rules for server %d",
            rules_created,
            server_id,
        )
