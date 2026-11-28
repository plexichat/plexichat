# Permissions

Plexichat authorizes actions with **string capabilities** such as `messages.send` or `admin.system`. A grant set is a JSON object that maps a permission name to a boolean: `true` grants the capability, while `false` or a missing key denies it. The base capability system is implemented in `src/core/auth/permissions.py`.

This page describes the **base** capability set that the authentication layer stores and checks. Server-, channel-, and conversation-specific policy is layered on top of these base permissions by the messaging modules and is outside the scope of this page.

The module exposes these helpers:

| Helper | Purpose |
| --- | --- |
| `has_permission(grants, required)` | Decide whether a grant set permits `required`. |
| `validate_permissions(grants, is_bot=False)` | Find unknown names and forbidden grants (especially for bots). |
| `merge_permissions(base, override)` | Combine two grant sets; `override` wins. |
| `permissions_to_json` / `permissions_from_json` | Serialize to / from the JSON string stored in the database. |
| `get_permission_categories()` | Group the catalog by its prefix. |

## How a permission check works

`has_permission(grants, required)` answers one question: does this grant set permit this one capability? It evaluates in this order:

1. **No grants.** If `grants` is `None` or empty, the answer is immediately `False`.
2. **Full wildcard.** If `grants` contains `"*": true`, the answer is `True`. `*` grants everything, including admin permissions.
3. **Exact match.** If `grants` contains the exact `required` name set to `true`, the answer is `True`.
4. **Prefix wildcards.** Otherwise, the function walks the dotted name from left to right and appends `.*` to each prefix. For `messages.send` it tests `messages.*` and then `messages.send.*`. If any tested key is `true`, the answer is `True`.
5. **Otherwise deny.**

A missing key and an explicit `false` are both denials. The prefixes are derived from the *required* name, so `messages.*` grants every `messages.` capability but nothing under `conversations.`. Only the `*` wildcard covers the whole catalog.

Use `validate_permissions()` to check a grant set before storing it: it reports unknown names and, for bots, forbidden grants.

## Catalog

`get_permission_categories()` groups each name by the text before its first dot. The catalog has **11 categories and 49 named permissions**. Descriptions below are the ones defined in the source catalog. A few groups carry a "future" comment in the source — that only means the base capability exists for messaging modules to build on; the entries themselves are real and can be granted and checked.

### `messages` (7)

| Permission | Description |
| --- | --- |
| `messages.send` | Send messages in conversations |
| `messages.read` | Read messages in conversations |
| `messages.edit` | Edit own messages |
| `messages.delete` | Delete own messages |
| `messages.delete_others` | Delete others messages (moderator) |
| `messages.pin` | Pin messages |
| `messages.react` | Add reactions to messages |

### `conversations` (7)

| Permission | Description |
| --- | --- |
| `conversations.create` | Create new conversations |
| `conversations.join` | Join conversations |
| `conversations.leave` | Leave conversations |
| `conversations.invite` | Invite others to conversations |
| `conversations.kick` | Remove others from conversations |
| `conversations.manage` | Manage conversation settings |
| `conversations.delete` | Delete conversations |

### `servers` (6)

| Permission | Description |
| --- | --- |
| `servers.create` | Create new servers |
| `servers.join` | Join servers |
| `servers.leave` | Leave servers |
| `servers.manage` | Manage server settings |
| `servers.delete` | Delete servers |
| `servers.invite` | Create server invites |

### `channels` (3)

| Permission | Description |
| --- | --- |
| `channels.create` | Create channels in servers |
| `channels.manage` | Manage channel settings |
| `channels.delete` | Delete channels |

### `roles` (4)

| Permission | Description |
| --- | --- |
| `roles.create` | Create roles in servers |
| `roles.manage` | Manage role permissions |
| `roles.assign` | Assign roles to members |
| `roles.delete` | Delete roles |

### `voice` (6)

| Permission | Description |
| --- | --- |
| `voice.join` | Join voice channels |
| `voice.speak` | Speak in voice channels |
| `voice.mute_others` | Mute other users |
| `voice.deafen_others` | Deafen other users |
| `voice.move_others` | Move users between channels |
| `voice.initiate` | Start voice calls |

### `video` (3)

| Permission | Description |
| --- | --- |
| `video.join` | Join video calls |
| `video.stream` | Stream video |
| `video.initiate` | Start video calls |

### `account` (3)

| Permission | Description |
| --- | --- |
| `account.edit_profile` | Edit own profile |
| `account.delete` | Delete own account |
| `account.view_others` | View other user profiles |

### `bots` (2)

| Permission | Description |
| --- | --- |
| `bots.create` | Create bot accounts |
| `bots.manage` | Manage own bots |

### `moderation` (5)

| Permission | Description |
| --- | --- |
| `moderation.ban` | Ban users from servers |
| `moderation.kick` | Kick users from servers |
| `moderation.mute` | Mute users in servers |
| `moderation.warn` | Warn users |
| `moderation.view_audit` | View moderation audit log |

### `admin` (3)

| Permission | Description |
| --- | --- |
| `admin.users` | Manage all users |
| `admin.servers` | Manage all servers |
| `admin.system` | System administration |

## Default grants

New user accounts start with `DEFAULT_USER_PERMISSIONS` (23 grants):

- **messages:** `send`, `read`, `edit`, `delete`, `react`
- **conversations:** `create`, `join`, `leave`, `invite`
- **servers:** `create`, `join`, `leave`
- **voice:** `join`, `speak`, `initiate`
- **video:** `join`, `stream`, `initiate`
- **account:** `edit_profile`, `delete`, `view_others`
- **bots:** `create`, `manage`

Bot accounts start with the smaller `DEFAULT_BOT_PERMISSIONS` (8 grants):

- **messages:** `send`, `read`, `edit`, `delete`, `react`
- **conversations:** `join`, `leave`
- **account:** `view_others`

Bots cannot create other bots, delete accounts, or initiate voice/video calls by default.

## Bot restrictions

`BOT_RESTRICTED_PERMISSIONS` is a set of capabilities a bot can never hold, directly or through a wildcard:

- `bots.create`
- `bots.manage`
- `account.delete`
- `admin.users`
- `admin.servers`
- `admin.system`

`validate_permissions(grants, is_bot=True)` returns `(valid, issues)`:

- Any name other than a known permission, `*`, or a `name.*` wildcard adds an "Unknown permission" issue.
- A restricted permission set to `true` adds a "Bots cannot have permission" issue.
- Wildcard grants are expanded by namespace. For a wildcard `p.*`, the namespace is `p`; for `*`, `*.*`, and `.*` it is the all-granting empty/`*` namespace. A wildcard is rejected when its namespace is empty/`*`, is itself a restricted permission, or is a parent of one. For example `admin.*` covers `admin.system`, `bots.*` covers `bots.create`, and `account.*` covers `account.delete`; all three are rejected. A wildcard with no restricted descendants, such as `messages.*`, is allowed for bots.

A wildcard explicitly set to `false` grants nothing and is accepted. The full `*` is rejected for bots but allowed for human accounts; it is the literal key checked at step 2 of `has_permission()`, while `*.*` is honored through the prefix-walk at step 4 — both are treated as all-granting here. The bot-management path `update_bot_permissions()` uses `validate_permissions()` as its gate, so a bot owner cannot escalate a bot through a `{"*": true}` write.

## Storage and merging

Grant sets are persisted as JSON strings. `permissions_to_json()` serializes a dict; `permissions_from_json()` parses it and returns an empty dict for an empty or missing string. `merge_permissions(base, override)` copies `base` then applies `override`, so later values replace earlier ones:

```python
from src.core.auth.permissions import (
    merge_permissions,
    permissions_from_json,
    permissions_to_json,
)

base = {"messages.send": True, "messages.read": True}
override = {"messages.read": False, "messages.delete": True}
merged = merge_permissions(base, override)
assert merged == {
    "messages.send": True,
    "messages.read": False,
    "messages.delete": True,
}
assert permissions_from_json(permissions_to_json(merged)) == merged
assert permissions_from_json("") == {}
```

## Try it yourself

From the repository root, save this as `check_permissions.py` and run `python check_permissions.py`:

```python
from src.core.auth.permissions import (
    DEFAULT_BOT_PERMISSIONS,
    DEFAULT_USER_PERMISSIONS,
    has_permission,
    validate_permissions,
)

# has_permission: wildcard, exact, prefix and denial behaviour
assert has_permission(DEFAULT_USER_PERMISSIONS, "messages.send") is True
assert has_permission(DEFAULT_USER_PERMISSIONS, "admin.system") is False
assert has_permission({"messages.*": True}, "messages.react") is True
assert has_permission({"messages.*": True}, "conversations.create") is False
assert has_permission({"*": True}, "admin.system") is True
assert has_permission({"messages.send": False}, "messages.send") is False
assert has_permission(None, "messages.send") is False

# validate_permissions: unknown names and bot restrictions
assert validate_permissions({"messages.send": True}) == (True, [])
assert validate_permissions({"unknown.permission": True})[0] is False
assert validate_permissions({"bots.create": True}, is_bot=True)[0] is False
assert validate_permissions({"admin.*": True}, is_bot=True)[0] is False
assert validate_permissions({"messages.*": True}, is_bot=True)[0] is True
assert validate_permissions({"*": True}, is_bot=True)[0] is False
assert validate_permissions({"*": True}, is_bot=False)[0] is True

assert "bots.create" not in DEFAULT_BOT_PERMISSIONS
print("permission checks OK")
```

## Related pages

- [Authentication](../api/authentication.md)
- [Security](../security.md)
- [Two-factor authentication](two-factor-authentication.md)
- [Passkeys](passkeys.md)
- [Role-based access control](../admin/rbac.md)
