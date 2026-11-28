# Permissions

Plexichat uses string-based capability names such as `messages.send` or
`admin.system`. A user's grants are stored as a JSON object that maps a
permission name to a boolean value. The authoritative implementation is
`src/core/auth/permissions.py`; this page describes the behavior of that file.

The module docstring notes that server- and DM-specific permission handling is
done separately in the messaging module, using these base permissions as a
foundation.

## Permission model

- A grant is a key in the JSON object whose value is truthy. A missing key or
  an explicit `false` value does not grant access.
- Names are hierarchical: a category prefix, a dot, and an action, for example
  `messages.send`.
- Two wildcard forms are supported: `*` (all permissions) and `category.*`
  (all permissions in that namespace).
- An empty grants object, or `None`, grants nothing.

## Checking a permission

`has_permission(user_permissions, required)` evaluates in this order:

1. If `user_permissions` is falsy, return `False`.
2. If `user_permissions["*"]` is true, return `True`.
3. If `user_permissions[required]` is true, return `True`.
4. Split `required` on dots and, for every prefix, append `.*` and return
   `True` if that key is true. For `messages.send` the wildcard keys tried are
   `messages.*` and then `messages.send.*`.

If none of these match, return `False`. Only truthy values grant access: a key
set to `false` never grants anything, and a wildcard grant does not require the
exact permission name to appear in the catalog.

## Validating a grant set

`validate_permissions(permissions, is_bot=False)` returns a tuple of
`(valid, issues)`, where `issues` is a list of human-readable strings.

For each key and value it checks:

- **Known name.** A key that is neither `*` nor ending in `.*` must exist in
  `PERMISSIONS`, otherwise the issue `Unknown permission: <name>` is added.
  Wildcard keys (`*`, `messages.*`, and also `*.*` and `.*`) bypass this check
  because they are not plain permission names.
- **Bot restrictions.** When `is_bot` is true and the value is truthy, a key
  that is one of the six bot-restricted permissions produces
  `Bots cannot have permission: <name>`.
- **Wildcard expansion for bots.** For a wildcard key, the namespace is the
  literal text before the trailing `.*`; for `*` it is the empty string, and
  for a plain permission it is not applicable. If the namespace is empty or
  `*`, equals a restricted permission, or is a dot-boundary prefix of one, each
  matching restricted permission produces
  `Bots cannot have permission: <restricted> (via <wildcard>)`.

Consequently `*` and `*.*` are rejected for bots because they cover every
scope, `bots.*` is rejected because it covers `bots.create` and `bots.manage`,
and `.*` is rejected as an empty namespace. A key such as `bot.*` is *not*
treated as `bots.*`: matching requires a dot boundary, so it does not expand to
any restricted permission.

## Other helpers

- `merge_permissions(base, override)` returns a shallow copy of `base` updated
  with `override`; override values take precedence.
- `permissions_to_json(permissions)` and `permissions_from_json(json_str)`
  serialize grants to a JSON string for database storage and parse them back.
  An empty string deserializes to `{}`.
- `get_permission_categories()` returns a dictionary mapping each category
  prefix to the list of permission names in that category, derived by splitting
  each name at its first dot.

## Runtime summary

The catalog defines **11 categories** and **49 permissions**.

Categories are grouped by the prefix before the first dot:

- **account** — profile and account management
- **admin** — system administration
- **bots** — bot account management
- **channels** — channel management within servers
- **conversations** — direct messages and group conversations
- **messages** — message actions
- **moderation** — moderation actions
- **roles** — role management within servers
- **servers** — community server management
- **video** — video calls
- **voice** — voice channels

The source marks the channels, roles, voice/video, and moderation groups as
future-oriented; these base permissions are the foundation that the messaging
module builds on for server- and DM-specific policy.

## Permission catalog

Descriptions below are taken from `PERMISSIONS` in the source file. A permission
marked **bot-restricted** is a member of `BOT_RESTRICTED_PERMISSIONS`.

### account

- `account.edit_profile` — Edit own profile
- `account.delete` — Delete own account (bot-restricted)
- `account.view_others` — View other user profiles

### admin

All three admin permissions are bot-restricted.

- `admin.users` — Manage all users
- `admin.servers` — Manage all servers
- `admin.system` — System administration

### bots

Both bot permissions are bot-restricted.

- `bots.create` — Create bot accounts
- `bots.manage` — Manage own bots

### channels

- `channels.create` — Create channels in servers
- `channels.manage` — Manage channel settings
- `channels.delete` — Delete channels

### conversations

- `conversations.create` — Create new conversations
- `conversations.join` — Join conversations
- `conversations.leave` — Leave conversations
- `conversations.invite` — Invite others to conversations
- `conversations.kick` — Remove others from conversations
- `conversations.manage` — Manage conversation settings
- `conversations.delete` — Delete conversations

### messages

- `messages.send` — Send messages in conversations
- `messages.read` — Read messages in conversations
- `messages.edit` — Edit own messages
- `messages.delete` — Delete own messages
- `messages.delete_others` — Delete others messages (moderator)
- `messages.pin` — Pin messages
- `messages.react` — Add reactions to messages

### moderation

- `moderation.ban` — Ban users from servers
- `moderation.kick` — Kick users from servers
- `moderation.mute` — Mute users in servers
- `moderation.warn` — Warn users
- `moderation.view_audit` — View moderation audit log

### roles

- `roles.create` — Create roles in servers
- `roles.manage` — Manage role permissions
- `roles.assign` — Assign roles to members
- `roles.delete` — Delete roles

### servers

- `servers.create` — Create new servers
- `servers.join` — Join servers
- `servers.leave` — Leave servers
- `servers.manage` — Manage server settings
- `servers.delete` — Delete servers
- `servers.invite` — Create server invites

### video

- `video.join` — Join video calls
- `video.stream` — Stream video
- `video.initiate` — Start video calls

### voice

- `voice.join` — Join voice channels
- `voice.speak` — Speak in voice channels
- `voice.mute_others` — Mute other users
- `voice.deafen_others` — Deafen other users
- `voice.move_others` — Move users between channels
- `voice.initiate` — Start voice calls

## Default grants

### User accounts

New user accounts receive the following 23 permissions by default
(`DEFAULT_USER_PERMISSIONS`):

`messages.send`, `messages.read`, `messages.edit`, `messages.delete`,
`messages.react`, `conversations.create`, `conversations.join`,
`conversations.leave`, `conversations.invite`, `servers.create`, `servers.join`,
`servers.leave`, `voice.join`, `voice.speak`, `voice.initiate`, `video.join`,
`video.stream`, `video.initiate`, `account.edit_profile`, `account.delete`,
`account.view_others`, `bots.create`, `bots.manage`.

### Bot accounts

Bot accounts receive the following 8 permissions by default
(`DEFAULT_BOT_PERMISSIONS`):

`messages.send`, `messages.read`, `messages.edit`, `messages.delete`,
`messages.react`, `conversations.join`, `conversations.leave`,
`account.view_others`.

By default bots cannot create other bots, initiate voice or video calls, or
delete accounts.

## Bot restrictions

`BOT_RESTRICTED_PERMISSIONS` contains exactly six permissions that bots can
never hold, whether granted directly or through a wildcard:

- `bots.create`
- `bots.manage`
- `account.delete`
- `admin.users`
- `admin.servers`
- `admin.system`

Use `validate_permissions(grants, is_bot=True)` to reject direct grants and
wildcards that would expand to any of these.

## Usage notes

- Wildcard grants such as `messages.*` and `*` broaden access substantially;
  grant them only to trusted roles.
- `merge_permissions()` applies override values last, so an explicit `false`
  in an override removes a grant inherited from the base set.
- Unknown plain permission names are reported by `validate_permissions()`,
  which helps catch typos in configuration.

## Related documentation

- [Authentication](../api/authentication.md)
- [Security](../security.md)
- [Password guidance](./password-guidance.md)
- [Two-factor authentication](./two-factor-authentication.md)
