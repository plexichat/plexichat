# Admin API

The admin surface is an operator-only set of REST endpoints shipped alongside the public API. It is assembled in `src/api/routes/admin/__init__.py` and mounted by `src/api/routes/__init__.py`. This page documents the routes, authorization scopes, payloads, and limits that exist in the current source. For third-party integrations prefer the public API ([API index](index.md), [authentication](authentication.md)).

## Base path

| Setting | Default | Defined in |
|---|---|---|
| `api.api_prefix` | `/api/v1` | `src/config_defaults.py`, `src/api/config.py` |
| `admin_ui.path` | `/admin` | `src/config_defaults.py` |

The admin router is included into the API router at `admin_ui.path`, and the API router is mounted at `api.api_prefix`. Every path on this page is therefore relative to:

```
/api/v1/admin
```

The four user-feature endpoints (badge catalog, tier catalog, and per-user features) are declared in `src/api/routes/features/tier_features.py` with `/admin/...` paths on a router that is mounted directly at the API prefix; they resolve to the same effective base.

## Access model

- **Credentials.** Log in with `POST /login` (and, when 2FA is configured, `/verify-otp`) to obtain an admin session token. Send it as `Authorization: Bearer <admin-token>`; `get_admin_from_token` in `src/api/routes/admin/utils.py` validates it via `admin.validate_session`.
- **Two gates per handler.** Most handlers first call `check_host_restriction(request)` — which enforces the configured `admin_ui.host_restriction.allowed_hosts` (loopback by default), a proxy-spoofing guard, and a provisional-license host allowlist — then `require_admin_permission(request, scope)`, which checks the concrete scope through `check_admin_permission`. Missing/invalid token is `401`; insufficient scope is `403`; a failed host check is `403` (or `404` when the UI is disabled).
- **Disabled UI.** `admin_ui.enabled` defaults to `true`. When it is `false` the admin router is still mounted, but routes that call `check_host_restriction` answer `404`. The tier/feature routes pass `require_admin_ui=False`, so they keep the host/licence/allowlist checks but do not require the standalone admin UI to be enabled.
- **Scope vocabulary.** Valid scopes are declared in `PERMISSION_SCOPES` in `src/core/admin/permissions.py`. Role creation and update call `validate_delegable_permissions`, which rejects unknown and wildcard (`*`, `users.*`) scopes with `400`, and `can_delegate_permissions`, which prevents an operator from granting scopes they do not themselves hold. See [RBAC](../admin/rbac.md) and [OAuth scopes](../oauth-scopes.md).
- **Feature-endpoint exception.** The four feature routes authenticate through `get_admin_access`, which accepts either a dedicated admin session **or** a normal user token carrying `administrator`, `admin.*`, or `*`. Admin membership alone is not sufficient: each route still checks a concrete scope (`users.read`, `users.tier`, or `config.read`) and returns `403` without it.
- **Approvals.** `admin_ui.approval_workflows.enabled` defaults to `true`; the default gated actions are `users.force_purge`, `users.delete`, and `servers.delete`, with `single_admin_bypass: true`, `approval_required_admins: 2`, a 48-hour timeout, and auto-approval after 72 hours. See [Approval workflows](../admin/approval-workflows.md).
- **Error shape.** Handlers return errors as `{"error": {"code": <status>, "message": "..."}}`. The parent router declares `400`, `401`, and `403` responses using `ErrorResponse`.

## Authentication and session management

Router: `src/api/routes/admin/auth.py`.

| Method | Path | Scope | Notes |
|---|---|---|---|
| `POST` | `/login` | — | Body `{"username", "password"}`. Returns `status: "success"` + `token`; `status: "otp_required"` or `"otp_setup_required"` + `admin_id`, `challenge_token` (and `otp_secret`, `otp_qr_uri` on setup). Failed logins are `401`, or `429` when rate-limited. |
| `POST` | `/verify-otp` | — | Body `{"admin_id", "code", "challenge_token", "is_setup"}`. Returns a token on success. |
| `POST` | `/logout` | — | Ends the admin session. |
| `POST` | `/auth/change-password` | valid session | Body `AdminChangePasswordRequest`. |
| `POST` | `/auth/force-password-change/{target_admin_id}` | `admin.edit` | Forces a password change for another admin. |
| `GET` | `/auth/security-status` | `admin.read` | 2FA and security status. |
| `POST` | `/auth/2fa/begin-setup` | valid session | Returns setup material. |
| `POST` | `/auth/2fa/disable` | valid session | Disables 2FA. |
| `POST` | `/auth/2fa/regenerate-backup-codes` | valid session | Returns fresh backup codes. |

## Users

Routers: `src/api/routes/admin/users/` (composed in `composer.py`), `src/api/routes/admin/users/admin_users.py`, and `src/api/routes/features/tier_features.py`. User IDs are parsed through the strict ASCII snowflake gate (`parse_id`); malformed IDs yield `400`.

### Profiles, quotas, badges, and notes

| Method | Path | Scope | Notes |
|---|---|---|---|
| `GET` | `/users/search` | `users.read` | Query-parameter search; returns `UserSearchListResponse`. |
| `GET` | `/users/scheduled-deletions` | `users.read` | Accounts in the 30-day deletion grace period. |
| `GET` | `/users/{user_id}` | `users.read` | `UserDetailsResponse`: `id`, `username`, `email`, `tier`, `badges`, `created_at`, `last_login`, `account_locked`, `locked_until`, `force_username_change`, `deletion_status`, `deletion_at`. |
| `PUT` | `/users/{user_id}/tier` | `users.tier` | Body `{"tier": "..."}`; returns `SuccessResponse`. |
| `GET` | `/users/{user_id}/storage` | `users.read` | Usage plus effective quota/override. |
| `PUT` | `/users/{user_id}/storage` | `users.storage` | Body `{"clear": true}` or `{"limit_bytes": <int>, "unlimited": false, "note": "..."}`; `limit_bytes` must be a non-negative integer, `note` at most 500 characters. Returns `{"success": true, "user_id": "...", ...status}`. |
| `POST` | `/users/{user_id}/badges/{badge}` | `users.badges` | Returns the updated badge list. |
| `DELETE` | `/users/{user_id}/badges/{badge}` | `users.badges` | Returns the updated badge list. |
| `GET` | `/users/{user_id}/notes` | `users.notes` | `UserNotesResponse`. |
| `POST` | `/users/{user_id}/notes` | `users.notes` | Body `{"notes": "..."}`; returns `SuccessResponse`. |

### Lifecycle

| Method | Path | Scope |
|---|---|---|
| `POST` | `/users/{user_id}/force-username-change` | `users.force_username_change` |
| `POST` | `/users/{user_id}/cancel-deletion` | `users.edit` |
| `POST` | `/users/{user_id}/delay-deletion` | `users.edit` |
| `POST` | `/users/{user_id}/force-purge` | `users.force_purge` |

There is no `POST /users/{user_id}/logout-all`. To revoke sessions use `POST /security/force-logout` (targeted) or `POST /security/logout-all` (global).

### Admin accounts

Role hierarchy is enforced: an operator can only manage admins at or below their own position.

| Method | Path | Scope |
|---|---|---|
| `GET` | `/admin-users` | `admin.read` |
| `GET` | `/admin-users/{user_id}` | `admin.read` |
| `POST` | `/admin-users` | `admin.edit` |
| `PUT` | `/admin-users/{user_id}` | `admin.edit` |
| `DELETE` | `/admin-users/{user_id}` | `admin.edit` |
| `POST` | `/admin-users/{user_id}/toggle-status` | `admin.edit` |

### Features, tiers, and badge catalog

These four routes use the dual-authentication `get_admin_access` dependency described above; each still checks the concrete scope listed.

| Method | Path | Scope | Response |
|---|---|---|---|
| `GET` | `/badges` | `config.read` | `BadgesResponse` — name, display name, description, icon, colour per available badge. |
| `GET` | `/tiers` | `config.read` | `TiersResponse` — tier limits plus the default tier. |
| `GET` | `/users/{user_id}/features` | `users.read` | `UserFeaturesResponse` — tier, badges, tier limits, `expires_at`. |
| `PUT` | `/users/{user_id}/features` | `users.tier` | `UserFeaturesResponse`; body `UpdateFeaturesRequest` (`rate_limit_tier`, `expires_at`, `notes`), all validated and bounded. |

## Servers

There is no dedicated `/admin/servers/*` route family. Server CRUD, channels, roles, bans, and AutoMod membership routes live in the public API under `/api/v1/servers` ([Servers API](servers.md)). The platform scope catalogue does define `servers.read`, `servers.edit`, `servers.delete`, and `servers.transfer`, and `servers.delete` is one of the default approval-gated actions, but no admin route in this tree checks those scopes — they are catalogue entries, not an admin authorization gate. The public server routes use the separate server-permission catalog ([Permissions](../end-user/permissions.md)) instead. Platform-wide moderation actions that target servers are under [Moderation](#moderation-and-automod) and take a `server_id` query parameter.

## Moderation and AutoMod

Router: `src/api/routes/admin/moderation.py`. Read endpoints require `reports.read`; review endpoints require `reports.action`.

| Method | Path | Scope | Notes |
|---|---|---|---|
| `GET` | `/reports` | `reports.read` | Enhanced reports. |
| `GET` | `/reports/counts` | `reports.read` | Counts. |
| `GET` | `/hash-reports` | `reports.read` | `HashReportResponse` list. |
| `GET` | `/hash-reports/counts` | `reports.read` | `HashReportCountsResponse`. |
| `POST` | `/hash-reports/{report_id}/review` | `reports.action` | `HashReportReviewResponse`. |
| `GET` | `/message-reports` | `reports.read` | `MessageReportResponse` list. |
| `GET` | `/message-reports/counts` | `reports.read` | Counts. |
| `POST` | `/message-reports/{report_id}/review` | `reports.action` | Review response. |
| `GET` | `/user-reports` | `reports.read` | `UserReportResponse` list. |
| `GET` | `/user-reports/counts` | `reports.read` | Counts. |
| `POST` | `/user-reports/{report_id}/review` | `reports.action` | Review response. |
| `GET` | `/blocked-hashes` | `blocked_hashes.read` | Blocked hash list. |
| `POST` | `/blocked-hashes` | `admin.moderation.hashes` | Body `{"hash_value", "reason"}`; 16/32-hex phash or 64-hex SHA-256. |
| `DELETE` | `/blocked-hashes/{hash_value}` | `admin.moderation.hashes` | `SuccessResponse`. |
| `GET` | `/blocked-users` | `blocked_users.read` | Blocked user list. |
| `POST` | `/blocked-users` | `admin.moderation.bans` | Blocks a user platform-wide. |
| `DELETE` | `/blocked-users/{user_id}` | `admin.moderation.bans` | `SuccessResponse`. |
| `GET` | `/automod/rules` | `automod.read` | Requires `?server_id=<snowflake>`; rules for that server. |
| `POST` | `/automod/rules` | `admin.moderation.rules` | Creates a server-scoped rule; body includes `server_id`, `name`, `rule_type`, `config`, `actions`, and optional `exempt_roles`, `exempt_channels`, `priority`, `check_all`, `enabled`. |
| `PATCH` | `/automod/rules/{rule_id}` | `admin.moderation.rules` | Updates a rule. |
| `DELETE` | `/automod/rules/{rule_id}` | `admin.moderation.rules` | `SuccessResponse`. |
| `GET` | `/automod/config` | `automod.read` | `AutomodConfigResponse`. |
| `PUT` | `/automod/config` | `admin.moderation.config` | Updates global AutoMod config. |

Note the distinct read/write scopes: listing blocked hashes/users and AutoMod rules uses the `*.read` scopes, while all writes use the `admin.moderation.*` scopes. See [Reports API](reports.md) and [Admin security](../admin/security.md).

## Configuration and capabilities

| Method | Path | Scope | Notes |
|---|---|---|---|
| `GET` | `/capabilities` | `config.read` | Router `capabilities.py` with prefix `/capabilities` and an empty sub-path. Returns `{"capabilities": {...}, "summary": {...}}`: availability state of each artifacts feature, including why unavailable. Cached briefly; gates run before the cache. Not the same route as the public `GET /capabilities` ([System API](system.md)). |

No admin route exposes arbitrary config edits; the scope catalogue includes `config.edit` and `config.security`, but they are not wired to an admin router path in this tree.

## Audit log

Router: `src/api/routes/admin/audit.py`. All three routes require `admin.audit.read`.

| Method | Path | Notes |
|---|---|---|
| `GET` | `/audit/logs` | Paginated search with bounded filters (`action_family`, `status`, `admin_id`, `target_type`, epoch `date_from`/`date_to`); invalid or overly wide ranges return `400`. |
| `GET` | `/audit/logs/stats` | Today's totals by action family. |
| `GET` | `/audit/logs/export` | `?format=csv` (default) or `?format=json`; same filters as the list; returns a file download. |

State-changing admin handlers write to this log; see [Audit logging](../admin/audit-logging.md).

## Telemetry

Router: `src/api/routes/admin/telemetry.py`. Reads require `metrics.read`; the reset requires `admin.telemetry.reset`. Telemetry is opt-in (`telemetry.enabled`).

| Method | Path | Scope | Notes |
|---|---|---|---|
| `GET` | `/telemetry/stats` | `metrics.read` | `TelemetryStatsResponse`. |
| `GET` | `/telemetry/history` | `metrics.read` | Requires `?endpoint=<path>`; optional `method` (default `GET`), `hours` (1–8760, default 24), `bucket_minutes` (1–1440, default 5). |
| `POST` | `/telemetry/reset` | `admin.telemetry.reset` | `TelemetryResetResponse`. |
| `GET` | `/telemetry/export` | `metrics.read` | `?format=json` (also CSV and plain text), `?hours=<1..8760>`. |

See the public [Telemetry API](telemetry.md) for the ingestion route (`POST /api/v1/telemetry/response-times`), which has its own limits.

## Database and migrations

Routers: `src/api/routes/admin/database.py` and `src/api/routes/admin/migrations.py`.

### Database health

| Method | Path | Scope |
|---|---|---|
| `GET` | `/database/pool-health` | `admin.database.read` |
| `GET` | `/database/migrations/status` | `maintenance` |
| `GET` | `/database/migrations/integrity` | `maintenance` |
| `POST` | `/database/migrations/apply-all` | `maintenance` **and** `admin.migrations.execute` |
| `POST` | `/database/migrations/apply/{version}` | `maintenance` **and** `admin.migrations.execute` |
| `POST` | `/database/migrations/rollback/{version}` | `maintenance` **and** `admin.migrations.execute` |

Where two scopes are listed, both `require_admin_permission` checks must pass (the request-scoped admin ID is memoised so the second check does not repeat the session lookup). See [Database](../database.md).

### Migration management

| Method | Path | Scope |
|---|---|---|
| `GET` | `/migrations` | `admin.migrations.read` |
| `GET` | `/migrations/status` | `admin.migrations.read` |
| `GET` | `/migrations/{version}` | `admin.migrations.read` |
| `POST` | `/migrations/{version}/run` | `admin.migrations.execute` |
| `POST` | `/migrations/{version}/rollback` | `admin.migrations.execute` **and** `maintenance` |
| `POST` | `/migrations/emergency-override` | `admin.migrations.execute` |

The `/migrations/*` routes and the `/database/migrations/*` routes are separate surfaces backed by different handlers. See [Migrations](../migrations.md).

### Search reindex

Router: `src/api/routes/admin/reindex.py`. All routes require `admin.data.reindex`; the mutating rebuild endpoints additionally require `maintenance`.

| Method | Path | Notes |
|---|---|---|
| `POST` | `/search/reindex` | Full rebuild; also `maintenance`. |
| `POST` | `/search/reindex/standalone` | Rebuild in a standalone worker; also `maintenance`. |
| `POST` | `/search/reindex/cancel` | Cancels a running reindex. |
| `GET` | `/search/reindex/status` | Progress: `in_progress`, `last_run`, `last_count`, `last_duration_ms`, `last_incremental`, `last_error`, `indexed_so_far`, `cancel_requested`. |
| `POST` | `/search/reindex/conversation/{conversation_id}` | Reindex one conversation; body `{"force": true}` rebuilds instead of updating; also `maintenance`. |

## Security controls

Router: `src/api/routes/admin/security.py`; the device overview is registered directly on the admin router by `src/api/routes/admin/__init__.py` and served by `device_trust.py`. Token rotation requires re-authentication (`_require_admin_reauth`).

| Method | Path | Scope |
|---|---|---|
| `GET` | `/security/blocked-ips` | `admin.security.ipblock` |
| `POST` | `/security/block-ip` | `admin.security.ipblock` |
| `DELETE` | `/security/unblock-ip/{ip_address}` | `admin.security.ipblock` |
| `GET` | `/security/access-tokens` | `admin.security.tokens` |
| `POST` | `/security/access-tokens` | `admin.security.tokens` |
| `GET` | `/security/access-tokens/{token_id}` | `admin.security.tokens` |
| `PATCH` | `/security/access-tokens/{token_id}` | `admin.security.tokens` |
| `POST` | `/security/access-tokens/{token_id}/rotate` | `admin.security.tokens` |
| `POST` | `/security/access-tokens/{token_id}/scopes` | `admin.security.tokens` |
| `DELETE` | `/security/access-tokens/{token_id}/scopes/{scope_id}` | `admin.security.tokens` |
| `POST` | `/security/access-tokens/{token_id}/revoke` | `admin.security.tokens` |
| `POST` | `/security/access-tokens/{token_id}/unrevoke` | `admin.security.tokens` |
| `GET` | `/security/banned-usernames` | `admin.security.usernames` |
| `POST` | `/security/banned-usernames` | `admin.security.usernames` |
| `DELETE` | `/security/banned-usernames/{pattern_id}` | `admin.security.usernames` |
| `POST` | `/security/force-logout` | `admin.security.sessions` |
| `POST` | `/security/lock-user` | `admin.security.sessions` |
| `POST` | `/security/unlock-user` | `admin.security.sessions` |
| `POST` | `/security/logout-all` | `admin.security.logout_all` |
| `GET` | `/device-trust/overview` | `admin.security.devices` |

## Roles and approvals

Routers: `src/api/routes/admin/roles.py` and `approvals.py`. Every role-management route requires `admin.roles`; every approvals route requires `admin.approvals`.

| Method | Path | Notes |
|---|---|---|
| `GET` | `/roles` / `/roles/{role_id}` | Role catalogue; the list response is briefly cached and invalidated on role writes. |
| `POST` | `/roles` | Body `{"name", "description", "permissions": {...}}`; wildcard/unknown scopes rejected with `400`. |
| `PUT` | `/roles/{role_id}` | Same scope validation and delegation checks. |
| `DELETE` | `/roles/{role_id}` | System roles cannot be deleted. |
| `POST` | `/roles/assign` | Assigns a role to an admin. |
| `DELETE` | `/roles/{admin_id}/{role_id}` | Revokes a role. |
| `GET` | `/admins/{admin_id}/roles` | Lists an admin's roles. |
| `GET` | `/approvals` / `/approvals/{approval_id}` | Queue and detail. |
| `POST` | `/approvals/request` | Body `{"action_type", "target_type"?, "target_id"?, "action_details"?}`. |
| `DELETE` | `/approvals/{approval_id}` | Cancels a pending request (super-admin only). |
| `POST` | `/approvals/{approval_id}/approve` | Body `ApprovalDecision` (`decision: "approve"`, optional `reason`). |
| `POST` | `/approvals/{approval_id}/reject` | Body `ApprovalDecision` (`decision: "reject"`, optional `reason`). |
| `GET` / `POST` | `/approvals/{approval_id}/comments` | `{"comment": "..."}` (1–1000 chars). |

Snowflake IDs in approval responses are serialised as decimal strings. An approved request is consumed by the gated action it authorises (single use). See [Approval workflows](../admin/approval-workflows.md).

## Data export (DSAR)

Router: `src/api/routes/admin/data_export.py`. See [Data export](../admin/data-export.md).

| Method | Path | Scope | Notes |
|---|---|---|---|
| `GET` | `/data-export` | `data_export.read` | `?status=`, `?limit=1..200` (default 50), `?offset=0..1000000`. |
| `GET` | `/data-export/{request_id}` | `data_export.read` | Serialised request detail. |
| `POST` | `/data-export/{request_id}/approve` | `data_export.process` | Approves for the harvester. |
| `POST` | `/data-export/{request_id}/deny` | `data_export.process` | Body `{"reason": "<1..500 chars>"}`. |
| `POST` | `/data-export/{request_id}/generate` | `data_export.process` | Manually triggers archive generation. |

`denial_reason` and `error_message` are redacted on read; snowflake IDs are returned as strings.

## Bots, artifacts, and licensing

| Method | Path | Scope |
|---|---|---|
| `GET` | `/bots/stats` | `admin.bots.read` |
| `GET` | `/bots/applications` | `admin.bots.read` |
| `GET` | `/bots/requests` | `admin.bots.read` |
| `GET` | `/artifacts` | `admin.artifacts.manage` |
| `DELETE` | `/artifacts/{artifact_id}` | `admin.artifacts.manage` |
| `POST` | `/artifacts/retention/purge` | `admin.artifacts.manage` |
| `POST` | `/artifacts/retention/server` | `admin.artifacts.manage` |
| `GET` | `/artifacts/features/{feature}?server_id=...` | `admin.artifacts.manage` |
| `POST` | `/artifacts/features/{feature}` | `admin.artifacts.manage` |
| `GET` | `/license/status` | `admin.license.manage` |
| `GET` | `/license/features` | `admin.license.manage` |
| `POST` | `/license/validate` | `admin.license.manage` |
| `POST` | `/license/apply` | `admin.license.manage` |
| `POST` | `/license/check` | `admin.license.manage` |

Routers: `bots.py`, `artifacts.py` (prefix `/artifacts`), `licensing.py` (prefix `/license`). The artifacts feature routes take the target server in `server_id` and a `settings` object in the POST body.

## Federation, dashboard, logs, tickets, and UI

| Method | Path | Scope | Notes |
|---|---|---|---|
| `GET` | `/plexijoin/connections` | `admin.plexijoin.manage` | Federation connections. |
| `POST` | `/plexijoin/connections` | `admin.plexijoin.manage` | Creates a connection. |
| `GET` | `/plexijoin/connections/{connection_id}` | `admin.plexijoin.manage` | Detail. |
| `DELETE` | `/plexijoin/connections/{connection_id}` | `admin.plexijoin.manage` | Removes it. |
| `POST` | `/plexijoin/connections/{connection_id}/test` | `admin.plexijoin.manage` | Tests it. |
| `GET` | `/plexijoin/requests` | `admin.plexijoin.manage` | Request queue. |
| `POST` | `/plexijoin/requests/{request_id}/approve` | `admin.plexijoin.manage` | Approve. |
| `POST` | `/plexijoin/requests/{request_id}/deny` | `admin.plexijoin.manage` | Deny. |
| `GET` | `/plexijoin/status` | `admin.plexijoin.manage` | Status. |
| `GET` | `/plexijoin/traffic` | `admin.plexijoin.manage` | Traffic. |
| `GET` | `/dashboard` | `metrics.read` | Operator dashboard. |
| `GET` / `PATCH` | `/dashboard/cross-worker-tuning` | `admin.dashboard.tuning` | Read / update poll-loop tuning. |
| `GET` | `/dashboard/cross-worker-tuning/audit` | `admin.audit.read` | Tuning change history. |
| `GET` | `/dashboard/system-alerts` | `metrics.read` | Alerts. |
| `GET` | `/dashboard/system-alerts/stats` | `metrics.read` | Alert stats. |
| `GET` | `/logs` | `logs.read` | List log files. |
| `GET` | `/logs/{filename}` | `logs.read` | Fetch one log. |
| `GET` | `/tickets` / `/tickets/{ticket_id}` | `tickets.read` | Ticket list/detail. |
| `PATCH` | `/tickets/{ticket_id}/status` | `tickets.close` | Update status. |
| `GET` | `/tickets/{ticket_id}/notes` | `tickets.read` | List notes. |
| `POST` | `/tickets/{ticket_id}/notes` | `tickets.respond` | Add a note. |

**HTML UI routes** (`src/api/routes/admin/ui.py`) are declared with `include_in_schema=False` and serve HTML or redirects: `GET /`, `/login`, `/ui`, `/ui-dashboard`, `/ui-migrations`, and static assets `/static/favicon.svg`, `/static/chart.umd.min.js`, `/static/dashboard.css`, `/static/dashboard.js`. All other routes on this page return JSON. Root-level `/admin` and `/admin/` redirects to `/api/v1/admin/ui` are registered only when `admin_ui.enabled` is `true`.

## Rate limits

Rate limiting is enforced by the shared `src.core.ratelimit` engine. Explicit per-route buckets in `src/core/ratelimit/config.py` (`DEFAULT_ROUTE_LIMITS`) cover three admin reads:

| Route | Requests | Window | Burst | Algorithm | Bucket |
|---|---|---|---|---|---|
| `GET /admin/ui-dashboard` | 120 | 60 s | 20 | token bucket | user |
| `GET /admin/telemetry/stats` | 120 | 60 s | 20 | token bucket | user |
| `GET /admin/database/pool-health` | 120 | 60 s | 20 | token bucket | user |

All other admin routes use the global/user/IP buckets configured under `rate_limiting` in `src/config_defaults.py`; there are no per-role tiers. When `rate_limiting.admin_bypass` is `true` (the default), requests identified by an admin session bypass these limits. Admin login has its own brute-force limiter (`admin_ui.rate_limit`: 5 attempts per 300 s, 900 s lockout) and returns `429`. See [Rate limits](../rate-limits.md) and [Configuration](../configuration.md).

## Examples

Substitute a token obtained from `/login`. The default host allowlist is loopback, so these run against a local instance.

```bash
ADMIN_TOKEN='<admin-session-token>'
BASE='http://127.0.0.1:8000/api/v1/admin'

# Log in (returns a token, or an OTP challenge)
curl -sS -X POST "$BASE/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<password>"}'

# Search users
curl -sS "$BASE/users/search?limit=25" \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# Read a user's effective storage quota
curl -sS "$BASE/users/123456789/storage" \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# Set a 1 GiB storage override with an audit note
curl -sS -X PUT "$BASE/users/123456789/storage" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"limit_bytes":1073741824,"unlimited":false,"note":"verified quota"}'

# Query the audit log as JSON
curl -sS "$BASE/audit/logs/export?format=json" \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# AutoMod rules for one server
curl -sS "$BASE/automod/rules?server_id=987654321" \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# Telemetry history for the last day
curl -sS "$BASE/telemetry/history?endpoint=/api/v1/messages&hours=24" \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# Deny a data-export request
curl -sS -X POST "$BASE/data-export/123456789/deny" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"reason":"Identity verification failed"}'
```

## Notes

- The admin surface is operator-focused; prefer the public API for integrations.
- JSON routes are documented in the OpenAPI schema; the HTML UI routes above are excluded from it.
- Source of truth: `src/api/routes/admin/__init__.py` and the router modules named in each section. Scope definitions live in `src/core/admin/permissions.py`.
