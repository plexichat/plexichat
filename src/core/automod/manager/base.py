from typing import Dict, Any

import utils.config as config
import utils.logger as logger
from src.core.base import BaseManager
from ..models import (
    RuleType,
    ActionType,
)
from ..rules import (
    KeywordRule,
    RegexRule,
    MessageSpamRule,
    MentionSpamRule,
    InviteLinkRule,
    ExternalLinkRule,
    CapsPercentageRule,
    MassEmojiRule,
    RepeatedCharsRule,
    AIModerationRule,
)
from ..rules.compiled_cache import CompiledRuleCache
from ..actions import (
    DeleteMessageAction,
    TimeoutUserAction,
    KickUserAction,
    BanUserAction,
    AlertModeratorsAction,
)
from ..ai import OpenAIAdapter, PerspectiveAdapter, CustomAdapter, ShieldstralAdapter
from .rules import RuleOpsMixin
from .evaluation import EvaluationMixin
from .actions import ActionMixin
from .exemptions import ExemptionMixin
from .reputation import ReputationMixin
from .audit import AuditMixin
from .tracking import TrackingMixin


class AutoModManager(
    RuleOpsMixin,
    EvaluationMixin,
    ActionMixin,
    ExemptionMixin,
    ReputationMixin,
    AuditMixin,
    TrackingMixin,
    BaseManager,
):
    """Core auto-moderation manager."""

    RULE_CLASSES = {
        RuleType.KEYWORD: KeywordRule,
        RuleType.REGEX: RegexRule,
        RuleType.MESSAGE_SPAM: MessageSpamRule,
        RuleType.MENTION_SPAM: MentionSpamRule,
        RuleType.INVITE_LINKS: InviteLinkRule,
        RuleType.EXTERNAL_LINKS: ExternalLinkRule,
        RuleType.CAPS_PERCENTAGE: CapsPercentageRule,
        RuleType.MASS_EMOJI: MassEmojiRule,
        RuleType.REPEATED_CHARS: RepeatedCharsRule,
        RuleType.AI_MODERATION: AIModerationRule,
    }

    ACTION_CLASSES = {
        ActionType.DELETE_MESSAGE: DeleteMessageAction,
        ActionType.TIMEOUT_USER: TimeoutUserAction,
        ActionType.KICK_USER: KickUserAction,
        ActionType.BAN_USER: BanUserAction,
        ActionType.ALERT_MODERATORS: AlertModeratorsAction,
    }

    def __init__(
        self, db, servers_module=None, messaging_module=None, notifications_module=None
    ):
        super().__init__(db)
        self._servers = servers_module
        self._messaging = messaging_module
        self._notifications = notifications_module
        self._config_reloading = False
        self._config = self._load_config()
        self._ai_adapters = {}
        # Compiled rule instances are reused across message checks; a config
        # reload drops them because some rules derive defaults from global
        # config at construction time.
        self._compiled_rules = CompiledRuleCache()

        self._init_ai_adapters()

        logger.info("AutoMod module initialized")

    def _load_config(self) -> Dict[str, Any]:
        defaults = {
            "enabled": True,
            "default_actions": ["delete_message", "alert_moderators"],
            "rate_limit_window": 60,
            "reputation_decay_rate": 1.0,
            "reputation_decay_interval": 86400,
            "max_violations_before_action": 1,
        }

        automod_config = config.get("automod", {})
        merged = {**defaults, **automod_config}
        # Remember the exact source value this process-local copy was built
        # from so ``_refresh_config_if_stale`` can detect a sibling worker's
        # committed change later (see its docstring). Only record it once the
        # merged copy exists, so a malformed section keeps retrying instead of
        # pinning the previous copy as current.
        self._config_source_key = repr(automod_config)
        return merged

    def _refresh_config_if_stale(self) -> None:
        """Reload the global config when a sibling worker changed it.

        ``_config`` is a process-local copy built once in ``__init__`` (and
        rebuilt by ``reload_config``). The admin update route persists the new
        ``automod`` section with ``config.set()`` -- which publishes through
        the shared config epoch -- but then calls ``reload_config()`` only in
        the worker that served the request. Every sibling kept enforcing the
        startup snapshot (``enabled``, AI credentials, violation thresholds)
        until restart, so a disabled AutoMod kept running and a rotated/
        revoked AI key stayed live on the other workers.

        Compare the current source value against the one this copy was built
        from and rebuild on a change. Keying on the *value* (rather than only
        a TTL or the shared epoch) matters: a reload that still reads an older
        local file copy must not mark a newer epoch as already observed, or
        the change would be lost forever. A failed read keeps the current copy
        (fail static, never crash message processing).
        """
        if getattr(self, "_config_reloading", False):
            return
        try:
            current = repr(config.get("automod", {}))
        except Exception:
            return
        if current == getattr(self, "_config_source_key", None):
            return
        try:
            self.reload_config()
        except Exception as e:
            logger.warning(f"AutoMod config refresh failed: {e}")

    def _init_ai_adapters(self):
        ai_config = self._config.get("ai", {})

        if ai_config.get("openai", {}).get("api_key"):
            self._ai_adapters["openai"] = OpenAIAdapter(ai_config["openai"])

        if ai_config.get("perspective", {}).get("api_key"):
            self._ai_adapters["perspective"] = PerspectiveAdapter(
                ai_config["perspective"]
            )

        if ai_config.get("custom", {}).get("endpoint_url"):
            self._ai_adapters["custom"] = CustomAdapter(ai_config["custom"])

        if ai_config.get("shieldstral", {}).get("endpoint_url"):
            self._ai_adapters["shieldstral"] = ShieldstralAdapter(
                ai_config["shieldstral"]
            )

    def reload_config(self) -> None:
        self._config_reloading = True
        try:
            self._config = self._load_config()
            self._ai_adapters = {}
            self._compiled_rules.clear()
            self._init_ai_adapters()
        finally:
            self._config_reloading = False
