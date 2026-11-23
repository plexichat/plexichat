"""
Permission utility functions - Pure functions for permission calculation.

These are stateless utility functions used by handlers for permission logic.
"""

import json
from collections import OrderedDict
from typing import Any, Dict, List, Optional

from src.core.security.hardening import HardeningViolation
from src.core.security.hardening.text import reject_control_characters

from .models import SERVER_PERMISSIONS
from .exceptions import InvalidPermissionKeyError, PermissionDeniedError

#: A role permission dict never legitimately exceeds the known vocabulary.
MAX_PERMISSION_ENTRIES = len(SERVER_PERMISSIONS)
#: Individual keys are short dotted identifiers; cap hostile string input.
MAX_PERMISSION_KEY_LENGTH = 64

#: The full-grant permission set is a request-invariant vocabulary: it depends
#: only on the static ``SERVER_PERMISSIONS`` catalog. Bulk member-list reads
#: resolve permissions once per member of a page, and an owner or an
#: administrator used to rebuild this dict comprehension on every resolution
#: (and again when channel overrides were applied) -- the same N keys inserted
#: over and over for one request. Build the template once; every caller gets a
#: fresh shallow copy so timeout restrictions and overrides still mutate only
#: their own result, never the shared template or another member's verdict.
_ALL_PERMISSIONS = {perm: True for perm in SERVER_PERMISSIONS}


#: Every server's ``@everyone`` role is seeded from the same snapshot
#: (``json.dumps(DEFAULT_EVERYONE_PERMISSIONS)``), and bulk permission hydration
#: resolves a whole page of those roles in one request. ``json.loads`` used to
#: decode that identical config blob once per role. Memoize by the FULL stored
#: string: it encodes every input to the parse, so a changed grant produces a
#: new key and can never observe stale permissions. The cache is bounded and
#: skips oversized keys, so a forged row cannot pin it with a huge string.
MAX_ROLE_PERMISSION_CACHE_ENTRIES = 64
_MAX_ROLE_PERMISSION_CACHE_KEY_BYTES = 64 * 1024


class _RolePermissionDecodeCache:
    """Bounded LRU of ``stored permissions JSON -> parsed permissions``."""

    def __init__(self, max_entries: int = MAX_ROLE_PERMISSION_CACHE_ENTRIES) -> None:
        self._max_entries = max(1, int(max_entries))
        self._entries: "OrderedDict[str, Any]" = OrderedDict()
        self._hits = 0
        self._misses = 0

    def get(self, key: str) -> tuple[bool, Any]:
        """Return ``(hit, value)`` so a cached failure is distinguishable."""
        if key in self._entries:
            self._hits += 1
            self._entries.move_to_end(key)
            return True, self._entries[key]
        self._misses += 1
        return False, None

    def put(self, key: str, value: Any) -> None:
        self._entries[key] = value
        if len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def stats(self) -> Dict[str, int]:
        return {
            "size": len(self._entries),
            "max_entries": self._max_entries,
            "hits": self._hits,
            "misses": self._misses,
        }


_ROLE_PERMISSION_CACHE = _RolePermissionDecodeCache()


#: A channel override's ``allow``/``deny`` column is also one JSON blob per row,
#: and the bulk channel-view resolver (role/@everyone notification fan-out)
#: hands the *same* channel override rows to every member of a page. Decoding
#: those identical strings inside ``apply_channel_overrides`` therefore paid one
#: full parse per recipient. Use a second bounded cache with the same rules:
#: key by the full stored string (a changed grant is a different key), skip
#: oversized keys, and cache a malformed blob's fail-closed ``{}`` too.
MAX_OVERRIDE_PERMISSION_CACHE_ENTRIES = 64
_OVERRIDE_PERMISSION_CACHE = _RolePermissionDecodeCache(
    MAX_OVERRIDE_PERMISSION_CACHE_ENTRIES
)


def _parse_role_permissions(raw: str) -> Any:
    """Decode one stored role-permissions string, sharing work across rows.

    The result is treated as immutable by the only caller below: it only reads
    keys/items, never mutates the decoded mapping. An unreadable blob still
    decodes to ``{}`` and is cached that way, so a corrupt row keeps failing
    closed without being re-parsed for every role that carries it.
    """
    use_cache = len(raw) <= _MAX_ROLE_PERMISSION_CACHE_KEY_BYTES
    if use_cache:
        hit, cached = _ROLE_PERMISSION_CACHE.get(raw)
        if hit:
            return cached
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        parsed = {}
    if use_cache:
        _ROLE_PERMISSION_CACHE.put(raw, parsed)
    return parsed


def _parse_override_permissions(raw: Any) -> Any:
    """Decode one channel-override allow/deny value, sharing work across members.

    Non-string values (callers may already hold a dict from a JSON cache) pass
    through untouched. Strings are decoded through a bounded cache exactly like
    role permission blobs: the result is read-only to the caller below, and a
    corrupt blob decodes to ``{}`` and is cached that way so it keeps failing
    closed without being re-parsed for every member that carries it.
    """
    if not isinstance(raw, str):
        return raw
    use_cache = len(raw) <= _MAX_ROLE_PERMISSION_CACHE_KEY_BYTES
    if use_cache:
        hit, cached = _OVERRIDE_PERMISSION_CACHE.get(raw)
        if hit:
            return cached
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        parsed = {}
    if use_cache:
        _OVERRIDE_PERMISSION_CACHE.put(raw, parsed)
    return parsed


def override_permission_decode_cache_stats() -> Dict[str, int]:
    """Hit/miss counters and size, for observability and regression tests."""
    return _OVERRIDE_PERMISSION_CACHE.stats()


def role_permission_decode_cache_stats() -> Dict[str, int]:
    """Hit/miss counters and size, for observability and regression tests."""
    return _ROLE_PERMISSION_CACHE.stats()


def validate_permission_dict(permissions: Optional[Dict[str, Any]]) -> None:
    """
    Validate a role permission dict against the SERVER_PERMISSIONS vocabulary.

    Rejects wildcard keys ("*" and "namespace.*") and any key that is not a
    defined server permission. Wildcards must never reach stored role
    permissions because has_permission() expands them into full grants.

    Raises:
        InvalidPermissionKeyError: On wildcard or unknown permission keys.
    """
    if not permissions:
        return
    if len(permissions) > MAX_PERMISSION_ENTRIES:
        raise InvalidPermissionKeyError(
            f"A role may carry at most {MAX_PERMISSION_ENTRIES} permission entries"
        )
    for key, value in permissions.items():
        if not isinstance(key, str):
            raise InvalidPermissionKeyError("Permission keys must be strings")
        try:
            key = reject_control_characters(key, "Permission key")
        except HardeningViolation as exc:
            raise InvalidPermissionKeyError(str(exc), key) from exc
        if len(key) > MAX_PERMISSION_KEY_LENGTH:
            raise InvalidPermissionKeyError(
                f"Permission key is too long: {key[:32]}...", key
            )
        # Permissions are booleans. A string/list value must never reach the
        # grant logic, where any truthy object would flip a permission on.
        if not isinstance(value, bool):
            raise InvalidPermissionKeyError(
                f"Permission value for {key} must be a boolean", key
            )
        if key == "*" or key.endswith(".*"):
            raise InvalidPermissionKeyError(
                f"Wildcard permissions are not allowed: {key}", key
            )
        if key not in SERVER_PERMISSIONS:
            raise InvalidPermissionKeyError(f"Unknown permission: {key}", key)


def check_permissions_grantable(
    editor_permissions: Dict[str, bool],
    requested: Optional[Dict[str, Any]],
) -> None:
    """
    Ensure the editor only grants permissions they themselves possess.

    Args:
        editor_permissions: The editor's resolved permission set in the server.
        requested: The permission dict being granted to the role.

    Raises:
        PermissionDeniedError: If a truthy requested permission is not held
            by the editor.
    """
    if not requested:
        return
    for perm, value in requested.items():
        if value and not editor_permissions.get(perm):
            raise PermissionDeniedError(
                f"Cannot grant a permission you do not possess: {perm}", perm
            )


def calculate_base_permissions(
    roles: List[Dict[str, Any]], is_owner: bool = False
) -> Dict[str, bool]:
    """
    Calculate base permissions from a list of roles.

    Permissions are combined using OR - if any role grants a permission, it is granted.

    Args:
        roles: List of role dicts with 'permissions' key
        is_owner: Whether the user is the server owner

    Returns:
        Dict of permission name to boolean
    """
    if is_owner:
        return dict(_ALL_PERMISSIONS)

    result = {}

    for role in roles:
        role_perms = role.get("permissions", {})
        if isinstance(role_perms, str):
            role_perms = _parse_role_permissions(role_perms)

        if not role_perms:
            continue

        # Administrator bypasses all permissions
        if role_perms.get("administrator"):
            return dict(_ALL_PERMISSIONS)

        for perm, value in role_perms.items():
            if value:
                result[perm] = True

    return result


def apply_channel_overrides(
    base_permissions: Dict[str, bool],
    role_overrides: List[Dict[str, Any]],
    member_override: Optional[Dict[str, Any]] = None,
) -> Dict[str, bool]:
    """
    Apply channel permission overrides to base permissions.

    Order of application:
    1. Start with base permissions from roles
    2. Apply role-specific overrides one role at a time, LOWEST position
       first (deny then allow per role)
    3. Apply member-specific override last (deny then allow)

    Applying each role's overwrite in position order (lowest first) means
    the highest-position role's decision wins for every permission: a deny
    on a high role beats an allow on a lower role, mirroring Discord's
    hierarchy semantics. Flattening every deny before every allow would let
    the lowest role's allow override the highest role's deny.

    Args:
        base_permissions: Base permissions from roles
        role_overrides: List of role override dicts with 'allow' and 'deny'
            keys, ordered LOWEST role position first (callers sort by
            srv_roles.position ascending)
        member_override: Optional member-specific override

    Returns:
        Final permissions dict
    """
    result = dict(base_permissions)

    # If user has administrator, skip overrides
    if result.get("administrator"):
        return dict(_ALL_PERMISSIONS)

    # Apply role overrides in the order given (lowest position first). Each
    # override is applied deny-then-allow, so later (higher-position) roles
    # win conflicts and within a single override allow still beats deny,
    # preserving the stored allow/deny semantics of a lone overwrite.
    for override in role_overrides:
        # The same channel override rows are applied to every member in a bulk
        # resolution, so their allow/deny blobs are decoded once and reused
        # rather than once per recipient. The decoded mapping is only iterated
        # below, never mutated, so sharing it is safe.
        allow = _parse_override_permissions(override.get("allow", {}))
        deny = _parse_override_permissions(override.get("deny", {}))

        for perm, value in deny.items():
            if value:
                result[perm] = False

        for perm, value in allow.items():
            if value:
                result[perm] = True

    # Apply member override last
    if member_override:
        allow = _parse_override_permissions(member_override.get("allow", {}))
        deny = _parse_override_permissions(member_override.get("deny", {}))

        # Deny first
        for perm, value in deny.items():
            if value:
                result[perm] = False

        # Then allow
        for perm, value in allow.items():
            if value:
                result[perm] = True

    return result


def has_permission(permissions: Dict[str, bool], permission: str) -> bool:
    """
    Check if a permission is granted.

    Supports wildcard permissions (e.g., 'messages.*' matches 'messages.send').

    Args:
        permissions: Dict of permission name to boolean
        permission: Permission to check

    Returns:
        True if permission is granted
    """
    # Administrator grants all permissions
    if permissions.get("administrator"):
        return True

    # Direct match
    if permissions.get(permission):
        return True

    # Check for wildcard match
    parts = permission.split(".")
    if len(parts) > 1:
        wildcard = f"{parts[0]}.*"
        if permissions.get(wildcard):
            return True

    # Check if user has full wildcard
    if permissions.get("*"):
        return True

    return False


def get_highest_role_position(roles: List[Dict[str, Any]]) -> int:
    """
    Get the highest role position from a list of roles.

    Higher position = more authority.

    Args:
        roles: List of role dicts with 'position' key

    Returns:
        Highest position value, or 0 if no roles
    """
    if not roles:
        return 0

    return max(role.get("position", 0) for role in roles)


def can_manage_role(
    user_roles: List[Dict[str, Any]],
    target_role: Dict[str, Any],
    is_owner: bool = False,
) -> bool:
    """
    Check if user can manage a target role based on hierarchy.

    User can only manage roles below their highest role.

    Args:
        user_roles: List of user's role dicts
        target_role: Target role dict
        is_owner: Whether user is server owner

    Returns:
        True if user can manage the role
    """
    if is_owner:
        return True

    user_position = get_highest_role_position(user_roles)
    target_position = target_role.get("position", 0)

    return user_position > target_position


def can_manage_member(
    user_roles: List[Dict[str, Any]],
    target_roles: List[Dict[str, Any]],
    is_owner: bool = False,
    target_is_owner: bool = False,
) -> bool:
    """
    Check if user can manage a target member based on role hierarchy.

    Args:
        user_roles: List of user's role dicts
        target_roles: List of target member's role dicts
        is_owner: Whether user is server owner
        target_is_owner: Whether target is server owner

    Returns:
        True if user can manage the member
    """
    # Cannot manage the owner
    if target_is_owner:
        return False

    # Owner can manage anyone
    if is_owner:
        return True

    user_position = get_highest_role_position(user_roles)
    target_position = get_highest_role_position(target_roles)

    return user_position > target_position
