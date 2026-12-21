"""Base class for PresenceManager mixins.

Declares typed attributes so pyright can resolve self._db, self._relationships,
etc. across all mixin files without suppression comments.
"""

from typing import Any, Dict, List, Optional

from src.core.base import BaseManager, SnowflakeID

from ..models import (
    Presence,
    UserStatus,
    Activity,
    ActivityType,
    TypingIndicator,
    CustomStatus,
)
from ..exceptions import (
    UserNotFoundError,
)
import utils.config as config
import utils.logger as logger


# Bounds (milliseconds) for config-supplied presence/typing timeouts. These
# values feed the TTLs on cross-worker shared-store keys: ``EXPIRE`` on
# ``presence:online_users`` / ``typing:*`` and the ``SET EX`` issued via
# ``cache_set`` for the cached presence snapshot. In a multi-node deployment
# an unbounded value is unsafe: ``0``/negative expires those shared keys
# immediately (liveness loss on every node) while a huge value keeps stale
# keys forever. Numeric input is clamped into this range; malformed input
# fails closed to the module default so a bad config can never produce an
# invalid TTL.
_MIN_TIMEOUT_MS = 1000
_MAX_TIMEOUT_MS = 24 * 60 * 60 * 1000
_DEFAULT_TYPING_TIMEOUT_MS = 6000
_DEFAULT_PRESENCE_TIMEOUT_MS = 300000

# Bounds (milliseconds) for ``presence.update_interval_ms``, the throttle on
# the shared online-set revalidation pass. Unlike the TTLs above this is a
# rate limit: every pass reads the cross-worker ``presence:online_users``
# index and runs DB lease queries, so a zero/negative/tiny value would repeat
# that work on every heartbeat of every worker. The floor allows at most one
# pass per second per worker; the ceiling keeps an absurd value from parking
# revalidation for a deployment's lifetime. Malformed input keeps the
# documented 60000 ms default.
_MIN_UPDATE_INTERVAL_MS = 1000
_MAX_UPDATE_INTERVAL_MS = 24 * 60 * 60 * 1000
_DEFAULT_UPDATE_INTERVAL_MS = 60000


def _bounded_ms(value: Any, default: int, minimum: int, maximum: int) -> int:
    """Coerce a config-supplied millisecond value into ``[minimum, maximum]``.

    Fails closed to ``default`` for malformed input (non-numeric, bool,
    NaN/inf). Valid numbers are clamped to the explicit bounds.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    if isinstance(value, float) and not value.is_integer():
        return default
    try:
        numeric = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(minimum, min(numeric, maximum))


def _bounded_timeout_ms(value: Any, default: int) -> int:
    """Coerce a config-supplied timeout (ms) into the timeout bounds."""
    return _bounded_ms(value, default, _MIN_TIMEOUT_MS, _MAX_TIMEOUT_MS)


def _bounded_update_interval_ms(value: Any) -> int:
    """Coerce ``presence.update_interval_ms`` into the revalidation bounds."""
    return _bounded_ms(
        value,
        _DEFAULT_UPDATE_INTERVAL_MS,
        _MIN_UPDATE_INTERVAL_MS,
        _MAX_UPDATE_INTERVAL_MS,
    )


#: Bounded tolerance for wall-clock skew between workers when a shared
#: ``last_seen`` stamp is used as proof of life. ``pres_presence.last_seen`` is
#: written by whichever worker last heartbeated the user, so a peer whose clock
#: leads ours legitimately writes a stamp slightly in the future. Anything
#: beyond this horizon is corrupt, not proof of life: every timeout/eviction
#: check compares the stamp against a cutoff, and ``now - last_seen`` stays
#: negative for a far-future stamp, so the member would never age out (the
#: shared online index would keep a dead worker's ghost, the startup sweep
#: would skip its row and the heartbeat throttle would never rewrite it).
#: Matches the gateway's session-creation skew tolerance.
PRESENCE_MAX_CLOCK_SKEW_MS = 60 * 1000


def _plausible_last_seen_ms(value: Any, now: int) -> Optional[int]:
    """Return a peer-written ``last_seen`` stamp only when it can be a lease.

    ``pres_presence.last_seen`` is the per-member liveness lease behind the
    shared ``presence:online_users`` index and is written by every worker, so
    it is untrusted here. A stamp beyond ``PRESENCE_MAX_CLOCK_SKEW_MS`` ahead
    of our clock is corrupt (see the constant); booleans and non-integers are
    not proof of life either. Stamps in the past are returned unchanged --
    callers apply their own timeout window.
    """
    if isinstance(value, bool):
        return None
    try:
        stamp = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if stamp > now + PRESENCE_MAX_CLOCK_SKEW_MS:
        return None
    return stamp


class PresenceManagerBase(BaseManager):
    """Base class providing typed access to shared state and utility methods."""

    _relationships: Any
    _servers: Any
    _config: Dict[str, Any]
    _typing_timeout_ms: int
    _presence_timeout_ms: int
    _update_interval_ms: int

    UserStatus = UserStatus
    ActivityType = ActivityType
    Presence = Presence
    Activity = Activity
    TypingIndicator = TypingIndicator
    CustomStatus = CustomStatus

    def get_presence(self, user_id: int, use_cache: bool = True) -> Presence:
        """Get full presence information. Overridden by PresenceMixin."""
        raise NotImplementedError

    def get_presences(self, user_ids: List[int]) -> List[Presence]:
        """Get presence for multiple users. Overridden by PresenceMixin."""
        raise NotImplementedError

    def get_status(self, user_id: int) -> UserStatus:
        """Get user status. Overridden by StatusMixin."""
        raise NotImplementedError

    def _cleanup_expired_custom_status(self, user_id: int) -> None:
        """Remove an expired custom status. Overridden by CustomStatusMixin."""
        raise NotImplementedError

    def _revalidate_online_users_set(self) -> None:
        """Evict stale members from the Valkey online-users set. Overridden by StatusMixin."""
        raise NotImplementedError

    def _reconcile_online_membership(self, user_id: int) -> None:
        """Repair one user's membership in the Valkey online index.

        Called from ``PresenceMixin`` on every heartbeat; implemented by
        ``StatusMixin``, which owns the online index.
        """
        raise NotImplementedError

    def __init__(
        self, db, auth_module=None, relationships_module=None, servers_module=None
    ):
        super().__init__(db, auth_module)
        self._relationships = relationships_module
        self._servers = servers_module
        self._config = self._load_config()

        self._typing_timeout_ms = _bounded_timeout_ms(
            self._config.get("typing_timeout_ms"), _DEFAULT_TYPING_TIMEOUT_MS
        )
        self._presence_timeout_ms = _bounded_timeout_ms(
            self._config.get("timeout_ms"), _DEFAULT_PRESENCE_TIMEOUT_MS
        )
        self._update_interval_ms = _bounded_update_interval_ms(
            self._config.get("update_interval_ms")
        )

        logger.info("Presence module initialized")

    def _load_config(self) -> Dict[str, Any]:
        """Load presence configuration."""
        return config.get("presence", {})

    def _validate_user(self, user_id: SnowflakeID) -> None:
        """Validate user exists."""
        if not self._user_exists(user_id):
            raise UserNotFoundError(f"User {user_id} not found")

    def _ensure_presence_record(self, user_id: SnowflakeID) -> None:
        """Ensure a presence record exists for user."""
        now = self._get_timestamp()
        self._db.insert_or_ignore(
            "pres_presence",
            ["user_id", "status", "last_seen", "updated_at"],
            (user_id, "offline", now, now),
        )

    def _reseed_presence_cache(self, user_id: SnowflakeID) -> Presence:
        """Fetch fresh presence from the database and refresh the cache.

        Mirrors the write pattern used by ``set_status``/``set_activity`` so
        mutating operations never hand back a stale cached presence.
        """
        from src.core.database import cache_set

        presence = self.get_presence(user_id, use_cache=False)
        try:
            cache_set(
                f"presence:{user_id}",
                self._presence_to_dict(presence),
                ttl=self._presence_timeout_ms // 1000,
            )
        except Exception as e:
            logger.debug(f"Failed to cache presence for user {user_id}: {e}")
        return presence

    def _presence_to_dict(self, presence: Presence) -> Dict[str, Any]:
        """Convert Presence model to dict for caching."""
        return {
            "user_id": presence.user_id,
            "status": presence.status.value,
            "custom_status": {
                "text": presence.custom_status.text,
                "emoji": presence.custom_status.emoji,
                "expires_at": presence.custom_status.expires_at,
                "created_at": presence.custom_status.created_at,
            }
            if presence.custom_status
            else None,
            "activity": {
                "activity_type": presence.activity.activity_type.value,
                "name": presence.activity.name,
                "details": presence.activity.details,
                "url": presence.activity.url,
                "state": presence.activity.state,
                "start_timestamp": presence.activity.start_timestamp,
                "end_timestamp": presence.activity.end_timestamp,
                "large_image": presence.activity.large_image,
                "large_text": presence.activity.large_text,
                "small_image": presence.activity.small_image,
                "small_text": presence.activity.small_text,
                "created_at": presence.activity.created_at,
            }
            if presence.activity
            else None,
            "last_seen": presence.last_seen,
            "updated_at": presence.updated_at,
            "current_channel_id": presence.current_channel_id,
            "current_server_id": presence.current_server_id,
        }

    def _dict_to_presence(self, data: Dict[str, Any]) -> Presence:
        """Convert cached dict to Presence model.

        The cached snapshot is peer-written: ``presence:{user_id}`` is
        stored in the shared Valkey tier by whichever sibling worker
        resolved the presence and read back here with no validation
        beyond shape. The numeric identity/timestamp fields were passed
        through verbatim, so a corrupt snapshot could hydrate a
        string/float/bool ``user_id`` (a different identity than the one
        named by the cache key -- the bulk path keys results by the
        *requested* id), a non-finite or string ``expires_at`` that the
        expiry gate in ``get_presence`` coerces with ``int()`` outside
        its try block (crashing the read, or keeping an expired custom
        status alive forever), and string/float ``last_seen`` /
        channel ids that downstream arithmetic and comparisons cannot
        order. The legitimate writers (``_presence_to_dict`` and
        ``cache_presence``) emit plain ints, so require exactly those
        types here and raise -- callers treat any raise as a cache miss
        and recompute from the authoritative rows.
        """
        custom_status = data.get("custom_status")
        activity = data.get("activity")
        if custom_status is not None and not isinstance(custom_status, dict):
            raise ValueError("cached custom_status is not an object")
        if activity is not None and not isinstance(activity, dict):
            raise ValueError("cached activity is not an object")

        def _required_id(value: Any, field: str) -> int:
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"cached presence {field} is not a plain id")
            return value

        def _optional_epoch(value: Any, field: str) -> Optional[int]:
            # Absent/None stays absent (the writer emits None for "no
            # expiry/channel"); anything present must be the plain
            # non-negative int epoch-ms the writer emits.
            if value is None:
                return None
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"cached presence {field} is not a plain epoch")
            return value

        def _epoch_or_zero(value: Any, field: str) -> int:
            parsed = _optional_epoch(value, field)
            return 0 if parsed is None else parsed

        return Presence(
            user_id=_required_id(data["user_id"], "user_id"),
            status=UserStatus(data["status"]),
            custom_status=CustomStatus(
                text=custom_status["text"],
                emoji=custom_status["emoji"],
                expires_at=_optional_epoch(
                    custom_status["expires_at"], "custom_status.expires_at"
                ),
                created_at=_epoch_or_zero(
                    custom_status.get("created_at", 0), "custom_status.created_at"
                ),
            )
            if custom_status
            else None,
            activity=Activity(
                activity_type=ActivityType(activity["activity_type"]),
                name=activity["name"],
                details=activity.get("details"),
                url=activity.get("url"),
                state=activity.get("state"),
                start_timestamp=_optional_epoch(
                    activity.get("start_timestamp"), "activity.start_timestamp"
                ),
                end_timestamp=_optional_epoch(
                    activity.get("end_timestamp"), "activity.end_timestamp"
                ),
                large_image=activity.get("large_image"),
                large_text=activity.get("large_text"),
                small_image=activity.get("small_image"),
                small_text=activity.get("small_text"),
                created_at=_epoch_or_zero(
                    activity.get("created_at", 0), "activity.created_at"
                ),
            )
            if activity
            else None,
            last_seen=_epoch_or_zero(data.get("last_seen", 0), "last_seen"),
            updated_at=_epoch_or_zero(data.get("updated_at", 0), "updated_at"),
            current_channel_id=(
                _required_id(data["current_channel_id"], "current_channel_id")
                if data.get("current_channel_id") is not None
                else None
            ),
            current_server_id=(
                _required_id(data["current_server_id"], "current_server_id")
                if data.get("current_server_id") is not None
                else None
            ),
        )
