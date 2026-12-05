# Role-based access control (RBAC)

This guide describes how Plexichat authorizes **admin** accounts: roles, permission scopes, the position hierarchy, the role-management API, approvals, and how authorization state is cached and invalidated.

The code is authoritative. The relevant committed sources are:

- `src/core/admin/permissions.py` — `PERMISSION_SCOPES`, the permission check, hierarchy helpers, delegation rules, approval integration, and cache invalidation.
- `src/api/routes/admin/roles.py` — the role-management HTTP routes and their guards.
- `src/core/admin/schema.py` — the `admin_roles` and `admin_role_assignments` tables.
- `src/core/admin/auth/auth_mixin.py` — built-in role seeding.
- `src/core/admin/permission_cache.py`, `src/core/admin/permission_grant_cache.py`, `src/core/admin/request_roles.py` — authorization caching.
- `src/api/routes/admin/audit.py` — audit endpoints.

Server ("guild") roles and channel permissions are a separate system. See [Permissions](../end-user/permissions.md) and the note in [Caching and invalidation](#caching-and-invalidation).

## Quick start

The admin JSON API is mounted at `<api_prefix><admin_ui.path>`, which defaults to `/api/v1/admin`. Both prefixes are configurable (`api.api_prefix` and `admin_ui.path` in [Default configuration reference](../default-config.md)); the examples below use the default and an admin bearer token.

```bash
export ADMIN_BASE="https://your-host.example/api/v1/admin"
export TOKEN="<admin bearer token>"

# List roles (default page size is 500, maximum 1000)
curl -sS "$ADMIN_BASE/roles?limit=100" \
  -H "Authorization: Bearer $TOKEN"

# Create a delegated, read-only role (no wildcard scopes)
curl -sS -X POST "$ADMIN_BASE/roles" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
        "name": "auditor",
        "description": "Read-only access to users and the audit log",
        "permissions": {"users.read": true, "admin.audit.read": true}
      }'

# Assign it to an admin. Role and admin ids are snowflakes; JSON uses strings.
curl -sS -X POST "$ADMIN_BASE/roles/assign" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"admin_id": "1234567890123456789", "role_id": "2234567890123456789"}'

# Verify the assignment
curl -sS "$ADMIN_BASE/admins/1234567890123456789/roles" \
  -H "Authorization: Bearer $TOKEN"
```

Every role-management route requires the `admin.roles` scope. Assignments take effect immediately (see [Caching and invalidation](#caching-and-invalidation)).

## The authorization model

### Roles and assignments

An admin's effective privileges come from the roles assigned to them:

- `admin_roles` stores `name` (unique), `description`, a JSON `permissions` object, `position`, and `is_system`.
- `admin_role_assignments` is the many-to-many link, keyed by `(admin_id, role_id)`.
- An admin may hold several roles. Permissions are the union of all assigned roles: one role granting a scope is sufficient.

### How a permission check is decided

`check_permission` in `src/core/admin/permissions.py` decides a single scope as follows:

1. If any assigned role grants the wildcard `*` as a boolean `true`, the check passes. This is the super-admin marker.
2. If the requested scope contains a dot (for example `reports.read`), the checker derives the family prefix (`reports.*`). If any role grants that prefix as `true`, the check passes. A role holding `reports.*` therefore satisfies `reports.read` and `reports.action`.
3. If any role grants the exact scope (for example `users.read`) as `true`, the check passes.
4. Otherwise the check fails with reason `Permission '<scope>' not granted in any assigned role`. No roles at all yields `No roles assigned to admin`.

Every route guard funnels through `require_admin_permission` (`src/api/routes/admin/utils.py`), which authenticates the bearer token and calls `check_admin_permission`; a failure is HTTP `403 Insufficient permissions`, and an unauthenticated request is `401`.

### Only `true` grants

Grant values are read strictly: only the JSON boolean `true` counts as a grant. A `false` value — or junk such as `"true"`, `1`, or `[]` from a legacy import or manual database edit — does not grant anything. There is no separate deny rule that cancels a grant from another role: a `false` in one role does not override a `true` in another. Malformed payloads fail closed and grant nothing.

### Wildcards are checkable but not delegable

`PERMISSION_SCOPES` documents wildcard family keys (`automod.*`, `reports.*`, `blocked_users.*`, `blocked_hashes.*`, `tickets.*`) and `*`. They are expanded by the permission check for roles that already hold them (the seeded super-admin role holds `*`), but the role API never accepts them from a caller. `validate_delegable_permissions` rejects `*`, any key ending in `.*`, any non-string key, any unknown key, and any non-boolean value with HTTP `400` (for example `400 wildcard permissions cannot be delegated` or `400 unknown permission scope: reports.resolve`).

To grant report access through the API, assign the concrete leaf scopes `reports.read` and `reports.action` instead of `reports.*`.

## Permission scope reference

These are the exact keys in `PERMISSION_SCOPES`. Only these keys are valid; scopes such as `users.force_password_change`, `servers.ban`, and `reports.resolve` do not exist. Wildcard keys (marked "wildcard") cannot be delegated through the role API.

### User management

| Scope | Description |
|-------|-------------|
| `users.read` | View user information and profiles |
| `users.edit` | Edit user profiles and basic settings |
| `users.delete` | Delete user accounts |
| `users.force_purge` | Immediately purge user accounts (dangerous) |
| `users.tier` | Modify user account tiers |
| `users.storage` | Manage per-user storage quotas |
| `users.badges` | Manage user badges |
| `users.notes` | View and edit internal admin notes |
| `users.lock` | Lock/unlock user accounts |
| `users.force_username_change` | Force username changes |

### Server management

| Scope | Description |
|-------|-------------|
| `servers.read` | View server information |
| `servers.edit` | Edit server settings |
| `servers.delete` | Delete servers |
| `servers.transfer` | Transfer server ownership |

There is no `servers.ban` scope. Platform-wide bans use `admin.moderation.bans`.

### Moderation and security

| Scope | Description |
|-------|-------------|
| `automod.*` | Full AutoMod management (wildcard) |
| `automod.read` | View AutoMod rules and settings |
| `automod.edit` | Edit AutoMod rules |
| `reports.*` | Full report management (wildcard) |
| `reports.read` | View reports |
| `reports.action` | Take action on reports |
| `blocked_users.*` | Full user-blocking management (wildcard) |
| `blocked_users.read` | View blocked users |
| `blocked_users.edit` | Block/unblock users |
| `blocked_hashes.*` | Full hash-blocking management (wildcard) |
| `blocked_hashes.read` | View blocked hashes |
| `blocked_hashes.edit` | Block/unblock hashes |
| `admin.moderation.bans` | Ban and unban users platform-wide |
| `admin.moderation.hashes` | Write and remove blocked content hashes |
| `admin.moderation.rules` | Create, update, and delete AutoMod rules on any server |
| `admin.moderation.config` | Modify the global AutoMod configuration |

There is no `reports.resolve` scope; report reviews use `reports.action`.

### System operations

| Scope | Description |
|-------|-------------|
| `config.read` | View system configuration |
| `config.edit` | Edit system configuration |
| `config.security` | Edit security-sensitive configuration |
| `metrics.read` | View system metrics and statistics |
| `logs.read` | View system logs |
| `maintenance` | Perform maintenance operations |

### Tickets and support

| Scope | Description |
|-------|-------------|
| `tickets.*` | Full ticket management (wildcard) |
| `tickets.read` | View tickets |
| `tickets.respond` | Respond to tickets |
| `tickets.close` | Close tickets |

### Admin management and audit

| Scope | Description |
|-------|-------------|
| `admin.read` | View admin accounts and roles |
| `admin.edit` | Edit admin accounts |
| `admin.roles` | Manage admin roles and permissions |
| `admin.approvals` | Handle approval workflows |
| `admin.audit.read` | View and export the admin audit log |

### Oversight, data, and platform operations

| Scope | Description |
|-------|-------------|
| `admin.bots.read` | View system-wide application and bot oversight data |
| `data_export.read` | View and manage data export requests |
| `data_export.process` | Approve, deny, and generate data exports |
| `admin.database.read` | View database pool health and connection statistics |
| `admin.migrations.read` | View migration status, metadata, and execution logs |
| `admin.migrations.execute` | Run, apply, and roll back database migrations |
| `admin.security.ipblock` | Block and unblock IP addresses platform-wide |
| `admin.security.tokens` | Create, rotate, and revoke permanent API access tokens |
| `admin.security.sessions` | Force logout and lock/unlock user accounts |
| `admin.security.logout_all` | Invalidate every user session platform-wide |
| `admin.security.usernames` | Manage banned username patterns |
| `admin.security.devices` | View device-trust state and effective session durations across all users |
| `admin.data.reindex` | Rebuild the search index (bulk message decryption) |
| `admin.artifacts.manage` | Force-delete artifacts and manage retention policies |
| `admin.dashboard.tuning` | Hot-reload cross-worker poll-loop tuning constants |
| `admin.license.manage` | Apply and force-revalidate licenses |
| `admin.plexijoin.manage` | Establish and sever cross-instance federation links |
| `admin.telemetry.reset` | Reset collected telemetry statistics |

### Super admin

| Scope | Description |
|-------|-------------|
| `*` | Full system access (wildcard; super-admin only, never assignable through the role API) |

## Built-in roles

`admin.setup()` seeds roles through `_seed_default_admin_roles` in `src/core/admin/auth/auth_mixin.py`. The seed uses create-if-absent writes so concurrent workers converge on the same rows.

| Role | `is_system` | `position` | Permissions | Notes |
|------|-------------|------------|-------------|-------|
| `super_admin` | `1` | `100` | `{"*": true}` | Full access; assigned to the built-in admin account. The role API refuses to update or delete system roles. |
| `support_admin` | `0` | `10` | `{"admin.read": true, "admin.edit": true}` | A normal, delegable role kept available for additional administrators. |

Creating an admin account with `role: "admin"` (the default is `support_admin`) lazily creates a non-system `admin` role at position `10` with `admin.read` and `admin.edit`.

There are no production default roles named `moderation_admin` or read-only; those names appear only in the self-test setup (`src/core/selftest/services/setup/admin.py`). Build custom roles for those functions with the API below.

## Position hierarchy

`position` is an integer used for management authority. Your authority is the **maximum** position across all your assigned roles (`get_admin_max_position`); a failed lookup yields a fail-closed sentinel so hierarchy gates deny instead of granting over an unreadable target.

- **Manage another admin** (`can_manage_admin`): your maximum position must be **strictly greater** than the target admin's maximum position. You cannot manage yourself.
- **Manage a role** (`can_manage_role`): for a non-system role, your maximum position must be strictly greater than the role's position. System-role handling is described below.
- **Assign or revoke a role** (`src/api/routes/admin/roles.py`): you must be able to manage **both** the target admin and the role. Assignment additionally requires the object-level delegation check described next.
- **Create a role**: `position` is optional and defaults to your maximum minus one. It must be at least `0` and strictly below your maximum; the request schema also caps it at `99`. A caller with maximum `0` cannot create a role.
- **Update or delete a role**: the role must be non-system and below your maximum position. Deletion also requires that no admin is assigned to it.

System roles (`is_system = 1`) are special:

- The HTTP API rejects updates to any system role with `403 Cannot modify system roles`, and rejects deletion with `403 Cannot delete system roles`.
- The core `can_manage_role` helper treats a system role as manageable only by an actor whose maximum position is at least `100`; the assign/revoke routes apply that same rule.
- The seeded `super_admin` is a system role at position `100`. "System" is the `is_system` flag, not a required numeric position for every system role.

Role mutations are compare-and-swap: the write re-asserts the hierarchy in SQL, so a concurrent promotion or reassignment produces `409 Role changed concurrently, retry` (or `409 Role or admin changed concurrently, retry`) instead of escalating privileges through a stale decision.

### Scope delegation

Holding `admin.roles` and outranking a role is not enough. `can_delegate_permissions` requires that you already hold every scope you write, directly or through its family wildcard; a holder of `*` may delegate any leaf scope:

- **Create/update**: a scope you do not hold yields `403 Cannot grant permissions you do not hold`.
- **Assign an existing role**: the role's stored scopes are checked the same way; a role carrying scopes you do not hold yields `403 Cannot assign a role carrying permissions you do not hold`.

This prevents privilege laundering by minting or handing out a role more powerful than the actor.

## Role-management API

All paths below are relative to `<admin-base>` (default `/api/v1/admin`). They require the `admin.roles` scope and pass the admin hostrestriction gate. Role and admin ids are snowflakes: serialize them as strings in JSON.

| Method | Path | Purpose | Notable errors |
|--------|------|---------|----------------|
| `GET` | `/roles?limit=&offset=` | List roles (default `limit=500`, max `1000`; `offset` default `0`) | `401`, `403`, `500` |
| `GET` | `/roles/{role_id}` | Get one role | `404` role not found |
| `POST` | `/roles` | Create a role | `400` validation, `403` hierarchy/delegation |
| `PUT` | `/roles/{role_id}` | Update description and/or permissions | `403` system role/hierarchy/delegation, `404`, `409` |
| `DELETE` | `/roles/{role_id}` | Delete an unassigned role | `400` still assigned, `403` system role/hierarchy, `404`, `409` |
| `POST` | `/roles/assign` | Assign a role to an admin | `400` bad ids/already assigned, `403`, `404`, `409` |
| `DELETE` | `/roles/{admin_id}/{role_id}` | Revoke a role from an admin | `403`, `404` assignment not found, `409` |
| `GET` | `/admins/{admin_id}/roles?limit=&offset=` | List an admin's roles (default `limit=500`) | `403`, `500` |

Request bodies:

```jsonc
// POST /roles  (RoleCreate)
{"name": "auditor", "description": "Read-only", "permissions": {"users.read": true}, "position": 20}

// PUT /roles/{role_id}  (RoleUpdate) — only these two fields are accepted
{"description": "Updated description", "permissions": {"users.read": true, "users.edit": true}}

// POST /roles/assign  (RoleAssignment)
{"admin_id": "1234567890123456789", "role_id": "2234567890123456789"}
```

`name` must be 1–50 characters and unique (`400 Role name already exists`); `description` is at most 500 characters. `permissions` must be an object mapping valid leaf scopes to booleans. `position` is accepted on creation only. `GET /roles` and `GET /admins/{id}/roles` responses are briefly cached and invalidated by role mutations.

### Audit log

Review role changes and other sensitive operations through the audit API (scope `admin.audit.read`):

```bash
curl -sS "$ADMIN_BASE/audit/logs?action_family=role&status=success&page=1&per_page=50" \
  -H "Authorization: Bearer $TOKEN"
curl -sS "$ADMIN_BASE/audit/logs/stats" -H "Authorization: Bearer $TOKEN"
curl -sS "$ADMIN_BASE/audit/logs/export?format=csv" -H "Authorization: Bearer $TOKEN"
```

Filters for `/audit/logs` are `action_family`, `status`, `admin_id`, `target_type`, `date_from`, `date_to` (millisecond timestamps), `page` (default `1`), and `per_page` (default `50`, max `200`). Export accepts `format=csv` (default) or `format=json`. The correct path is `/audit/logs`; `/audit-log` is not a route. See [Audit logging](audit-logging.md).

## Approvals

Sensitive actions can require a second administrator. `APPROVAL_REQUIRED_ACTIONS` in `src/core/admin/permissions.py` is the canonical set and includes `users.force_purge`, `users.delete`, `servers.delete`, `config.security`, `admin.roles`, `migrations.run`, `migrations.rollback`, `migrations.apply_all`, `migrations.emergency_override`, `search.reindex`, and `artifacts.force_delete`. Operators may add actions via `approval_workflows.require_approval_for`, but cannot remove the canonical ones.

`check_approval_required` behaves as follows:

- If approval workflows are disabled, the action is allowed.
- With `single_admin_bypass` (default `true`), an installation with exactly one admin is allowed.
- A super admin (holding `*`) bypasses approval.
- Otherwise a pending row is written to `admin_approvals` with `approval_required_admins` approvers (default `2`) and `approval_timeout_hours` (default `48`), and the caller receives `requires_approval` with an `approval_id`.

Role creation, update, deletion, assignment, and revocation all use the `admin.roles` scope and are audited. See [Approval workflows](approval-workflows.md).

## Configuration

The defaults in `src/config_defaults.py` include:

```yaml
admin_ui:
  rbac:
    enabled: true
    default_role: "super_admin"
```

A precise note for this revision: `require_admin_permission` always calls the permission check, and no code reads `admin_ui.rbac.enabled` or `admin_ui.rbac.default_role`. Setting `enabled: false` does **not** disable permission checks, and `default_role` does not auto-assign a role; role assignment is explicit through the API. Admin route availability is instead gated by `check_host_restriction` (including `admin_ui.enabled`, the configured host allowlist, and licensing host checks). Use the API and hierarchy rules in this guide as the actual control surface. See [Default configuration reference](../default-config.md) and [Getting started](getting-started.md).

## Caching and invalidation

Authorization state is cached briefly, but every privilege mutation invalidates it immediately. The caches are fail-closed: errors and malformed rows produce no grant and no cached verdict.

- **Request-scoped session roles** (`src/core/admin/request_roles.py`): successful session validation selects the caller's role permission payloads in the same query. `check_permission` reuses them for the rest of the request and memoizes the parsed JSON once. Values live in `ContextVar`s guarded by database identity, admin id, and the bound request context, so one request can never see another's roles.
- **Position cache** (`src/core/admin/permission_cache.py`): memoizes `(database, admin) -> max(position)` for `1.0` second, bounded at `512` entries, keyed by a monotonic database token (plus configured DB path) so a repointed database cannot inherit another's positions.
- **Grant cache** (`src/core/admin/permission_grant_cache.py`): memoizes the granted scope set keyed by `(database, credential, admin)` for `1.0` second, bounded at `512` entries. The credential is a one-way session fingerprint, never the raw token.
- **Generation barrier**: both bounded caches carry a monotonic `_GENERATION` counter. A load that starts before a privilege mutation is discarded (retried) rather than written back with a fresh TTL, so a revoked scope or demoted position cannot be resurrected by a slow read.
- **Invalidation choke point**: `invalidate_admin_permission_caches()` clears the request-scoped roles, the position cache, and the grant cache. `log_admin_action` calls it for `PRIVILEGE_MUTATING_ACTIONS` (role create/update/delete/assign/revoke, admin-user lifecycle, approval decisions, tier changes, and destructive operations). The role routes also call `invalidate_privilege_caches()` for user auth state and `invalidate_admin_read_caches()` for the rendered role catalog and admin-role lists. A revoked permission or demotion therefore takes effect on the very next check in the same request.

### Relation to server-scoped RBAC epochs

Admin RBAC above is distinct from channel/server permission checks. Server channel decisions are cached in `src/core/servers/channel_access_cache.py` under the key `(user, channel, permission, (server_epoch, user_epoch))`. Those epochs are advanced by every role, membership, override, or ownership mutation and are mirrored across workers from Valkey counters (`rbac:epoch:s:{server_id}` and `rbac:epoch:u:{server_id}:{user_id}`), so a revocation on one worker retires the key on all workers; the shared counters are clamped to a per-scope high-water mark so a stale replica read or a Valkey restart cannot move a version backwards. Consumers such as gateway audience emission fold the current server epoch into their cache keys and skip the memo when the epoch cannot be read (`src/core/events/gateway_emit.py`). These epochs do not version admin role checks. See [Permissions](../end-user/permissions.md).

## Best practices

- **Least privilege**: assign only the scopes an admin needs. Use concrete leaf scopes; wildcards are never delegable through the API.
- **Prefer reusable roles**: create roles for common functions rather than editing many accounts individually.
- **Separate duties**: keep role management (`admin.roles`), approvals (`admin.approvals`), and audit access (`admin.audit.read`) in distinct roles where practical.
- **Respect hierarchy**: keep custom roles strictly below your own maximum position; never rely on `admin_ui.rbac.enabled` for safety.
- **Audit and review**: query `/audit/logs` regularly, and revoke temporary elevated roles when the task ends.

## Troubleshooting

| Symptom | Cause and fix |
|---------|---------------|
| `400 wildcard permissions cannot be delegated` | A key is `*` or ends in `.*`. Use concrete scopes such as `reports.read` and `reports.action`. |
| `400 unknown permission scope: ...` | The key is not in `PERMISSION_SCOPES`. Check spelling: `users.force_username_change`, not `users.force_password_change`; `admin.moderation.bans`, not `servers.ban`; `reports.action`, not `reports.resolve`. |
| `403 Insufficient permissions` | The admin lacks the exact route scope (or a family wildcard / `*`). Check `GET /admins/{id}/roles`. |
| `403 Cannot grant permissions you do not hold` | Delegation is limited to scopes the actor already holds (or holds via wildcard or `*`). |
| `403 Cannot assign roles to admins at or above your own position` / `Cannot manage roles at or above your own position` | Your maximum position must strictly exceed both the target admin's maximum and the role's position. |
| `403 Cannot modify/delete system roles` | `is_system = 1` roles are immutable through the role API. |
| `400 Cannot delete role that is assigned to admins` | Revoke all assignments first. |
| `404` on `/audit-log` | The audit API is at `/audit/logs`. |
| `409 Role changed concurrently, retry` | A concurrent mutation changed the role or admin; re-read and retry. |
| A revoked scope still appears granted | Let the mutation's audit entry complete; caches are invalidated on the write. Verify with `GET /admins/{id}/roles`. |

For broader admin topics, see [Admin operations](operations.md), [User management](user-management.md), [Server management](server-management.md), [Security](security.md), and [Troubleshooting](troubleshooting.md). The HTTP surface is summarized in [Admin API](../api/admin.md).

## See also

- [Admin documentation index](index.md)
- [Getting started](getting-started.md)
- [Approval workflows](approval-workflows.md)
- [Audit logging](audit-logging.md)
- [Data export](data-export.md)
- [Admin API reference](../api/admin.md)
- [Default configuration reference](../default-config.md)
