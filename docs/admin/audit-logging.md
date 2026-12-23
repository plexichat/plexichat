# Admin audit log

Plexichat records privileged administrative actions in a dual audit trail: a
human-readable file log and a queryable database table. This guide describes
what is written, how the write path behaves, and how to read, filter and export
the records.

The implementation is split across four committed modules:

- `src/core/admin/permissions.py` — `log_admin_action()`, the permission
  vocabulary and the set of actions that must always reach the database.
- `src/core/admin/logging.py` — `AdminLogger` / `AdminLogEntry`, the actual
  file and database sinks.
- `src/core/admin/schema.py` — the `admin_audit_log` table and its indexes.
- `src/api/routes/admin/audit.py` — the read-only list, stats and export API.

## Before you begin

You need an admin session with the `admin.audit.read` scope, which is declared
in `PERMISSION_SCOPES` in `src/core/admin/permissions.py`. A role carrying the
super-admin `*` scope also grants it; `admin.*` is not a declared scope.
Wildcards are reserved for system roles: `validate_delegable_permissions()`
rejects `*`, `scope.*`, unknown keys and non-boolean values in role
create/update payloads. See [RBAC](rbac.md).

Two server-side gates run on every audit request in
`src/api/routes/admin/audit.py`, before any cache is consulted:

- `check_host_restriction()` enforces `admin_ui.host_restriction` (enabled by
  default with `127.0.0.1`, `localhost` and `::1` allowed) and the
  `admin_ui.enabled` gate. A rejected host gets `403`.
- `require_admin_permission(request, "admin.audit.read")` validates the admin
  token and the scope; it raises `401` when unauthenticated and `403` when the
  scope is missing.

All endpoints below are relative to the admin base path: the API router is
mounted at `api.api_prefix` (default `/api/v1`) and the admin router at
`admin_ui.path` (default `/admin`). With defaults the base is therefore
`/api/v1/admin`.

## How an entry is written

`log_admin_action(db, admin_id, action, ...)` in
`src/core/admin/permissions.py` is the common entry point used by admin routes
(either directly or through `log_admin_mutation()` in
`src/api/routes/admin/_audit.py`). It reads `admin_ui.audit.log_to_file` and
`admin_ui.audit.log_to_database`, builds an `AdminLogEntry` and calls
`AdminLogger.log_action()`.

### What the sink guarantees

- **Actor binding.** `AdminLogger.log_action()` replaces the caller-supplied
  `admin_id` with the identity the server authenticated for the current request
  (`_server_authoritative_actor()` reads
  `src.api.middleware.request_context.current_context()`). A caller value is
  kept only when there is no request user, for example at startup, in workers
  or in internal calls. A forged actor cannot be written to the permanent
  trail from an HTTP request.
- **File sink.** Entries go to the separate `admin` logger. The rendered line
  contains `AdminID=`, `Action=`, optional `Target=`, `TargetID=`, `IP=`,
  non-success `Status=`, `Details=` and `Metadata=` fields. Because this logger
  has no application sanitizing filter, every dynamic field is passed through
  `_escape_log_control_characters()`: CR/LF, Unicode line/paragraph
  separators, bidi controls, ANSI escapes and other control characters become
  visible `\xNN` / `\uNNNN` sequences, so one entry cannot forge extra lines in
  a SIEM-shipped log.
- **Status in file logs.** Success is logged at `INFO`; any other status is
  logged at `WARNING`.
- **Database sink.** `created_at` is set by the sink to
  `int(time.time() * 1000)` — UTC epoch milliseconds. A `details` dict is
  JSON-encoded; when metadata is present it is appended to `details` after a
  ` | ` separator. `target_user_id` is taken from `metadata["target_user_id"]`
  when supplied, otherwise from `target_id` when `target_type == "user"`.
- **Legacy schema compatibility.** The logger checks whether
  `admin_audit_log.target_user_id` exists and picks one of two `INSERT` shapes.
  The verdict is memoised for 30 seconds, capped at 16 entries, and a failed
  introspection is never cached — it takes the extended-schema branch so the
  insert surfaces a real error instead of silently writing a truncated row.
  Run `clear_admin_schema_cache()` after a migration changes the table.
- **Cache freshness.** A successful write invalidates the short-TTL
  `audit_stats` summary so the dashboard's next poll recomputes today's totals.

### Actions that always reach the database

Even if an operator sets `admin_ui.audit.log_to_database: false`,
`log_admin_action()` forces database logging for every identifier in
`PRIVILEGE_MUTATING_ACTIONS` in `src/core/admin/permissions.py`. The same
mutation also drops request-scoped role/permission caches, so a revoked scope
cannot be used for a later check in the same request:

```
The set spans admin login/OTP failures, admin-account and credential lifecycle
(including self-service password and 2FA changes), role changes, approval
decisions, platform-wide account-state changes (ban/unban, lock/unlock,
session revocation), access-token lifecycle, migration emergency overrides,
licence apply/check, cross-worker tuning updates, Plexijoin link changes,
server/channel/role/member moderation, storage and tier changes, and forced
username changes.
```

The authoritative list is `PRIVILEGE_MUTATING_ACTIONS` in the source; the
grouping above is a summary, not an exhaustive copy.

Note: `sensitive_actions_always_db` is present in the shipped defaults, but
the committed write path does not read it — the hard guarantee above comes
from `PRIVILEGE_MUTATING_ACTIONS`. Do not rely on that config key to widen or
narrow the always-DB set.

## Configure audit logging

```yaml
admin_ui:
  enabled: true
  path: /admin
  audit:
    log_to_file: true
    log_to_database: true
    sensitive_actions_always_db: true  # shipped default; not read by the sink
    retention_days: 365                # retention target, not an automatic job
  host_restriction:
    enabled: true
    allowed_hosts: ["127.0.0.1", "localhost", "::1"]

logging:
  level: DEBUG
  max_bytes: 10485760
  backup_count: 5
  rotate: true
  zip_logs: true
```

All values above are the committed defaults in `src/config_defaults.py`.

| Setting | Default | Effect |
|---|---|---|
| `admin_ui.audit.log_to_file` | `true` | Write each entry through the `admin` file logger. |
| `admin_ui.audit.log_to_database` | `true` | Insert each entry into `admin_audit_log` (overridden to `true` for the actions listed above). |
| `admin_ui.audit.sensitive_actions_always_db` | `true` | Documented in defaults only; the enforced list is `PRIVILEGE_MUTATING_ACTIONS`. |
| `admin_ui.audit.retention_days` | `365` | Documents the intended retention window; no committed job prunes rows automatically. |
| `logging.max_bytes` / `logging.backup_count` / `logging.rotate` | `10485760` / `5` / `true` | Rotation of the standard Python file logs. |
| `logging.zip_logs` | `true` | Compress rotated logs. |

Two query-side settings are read separately by `src/api/routes/admin/audit.py`
from the `admin.audit` config mapping (best effort), not from
`admin_ui.audit`:

| Setting | Default | Effect |
|---|---|---|
| `admin.audit.require_indexed_filter` | `false` | When `true`, reject unfiltered list/export scans with `400` instead of injecting a bounded date predicate. |
| `admin.audit.max_scan_days` | `366` | Width of the automatically injected lower `created_at` bound for unfiltered scans. |

Log files are placed under the resolved logs directory. On Linux this is the
XDG state directory (`$XDG_STATE_HOME/plexichat/logs`, by default
`~/.local/state/plexichat/logs`); legacy installs keep `~/.plexichat/logs`.
See `src/runtime_paths.py`.

## Database schema

Created in `src/core/admin/schema.py`:

```sql
CREATE TABLE IF NOT EXISTS admin_audit_log (
    id INTEGER PRIMARY KEY,
    admin_id INTEGER NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT,
    target_id INTEGER,
    target_user_id INTEGER,
    details TEXT,
    ip_address TEXT,
    user_agent TEXT,
    status TEXT NOT NULL DEFAULT 'success',
    created_at INTEGER NOT NULL
);
```

`created_at` is UTC epoch **milliseconds**. `status` defaults to `success`;
the provided helpers write `failed` on unsuccessful logins, password changes
and OTP setup, and `log_admin_action()` also accepts `pending_approval`.
`target_type` is set by the helper used: `user`, `server`, `admin` (role
changes) or `approval` (approval decisions). `target_user_id` is populated as
described above.

Indexes committed for this table:

```sql
CREATE INDEX IF NOT EXISTS idx_admin_audit_admin ON admin_audit_log(admin_id);
CREATE INDEX IF NOT EXISTS idx_admin_audit_admin_created ON admin_audit_log(admin_id, created_at);
CREATE INDEX IF NOT EXISTS idx_admin_audit_action ON admin_audit_log(action);
CREATE INDEX IF NOT EXISTS idx_admin_audit_action_created ON admin_audit_log(action, created_at);
CREATE INDEX IF NOT EXISTS idx_admin_audit_target ON admin_audit_log(target_type, target_id);
CREATE INDEX IF NOT EXISTS idx_admin_audit_target_created ON admin_audit_log(target_type, created_at);
CREATE INDEX IF NOT EXISTS idx_admin_audit_created ON admin_audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_admin_audit_status ON admin_audit_log(status);
CREATE INDEX IF NOT EXISTS idx_admin_audit_created_status_action ON admin_audit_log(created_at, status, action);
```

Migrations `011`, `012` and `015` add the composite action/created, covering
stats and target/created indexes respectively.

## What appears in the log

`src/core/admin/logging.py` provides named helpers for the core families:

| Helper | `action` | `status` / target |
|---|---|---|
| `log_login()` | `login` | `success` or `failed` |
| `log_logout()` | `logout` | `success` |
| `log_password_change()` | `password_change` | `success` or `failed` |
| `log_otp_setup()` | `otp_setup` | `success` or `failed` |
| `log_user_action()` | supplied by the caller | `target_type=user`, `target_id` is the user id |
| `log_server_action()` | supplied by the caller | `target_type=server` |
| `log_role_change()` | `role_assign` or `role_revoke` | `target_type=admin`, `details=RoleID=<id>` |
| `log_approval_request()` | `approval_request:<action_type>` | caller-supplied target |
| `log_approval_decision()` | `approval_approve` or `approval_reject` | `target_type=approval` |

A failed login is therefore an entry with `action=login` and `status=failed`,
not a separate `login_failed` action. In addition, mutating admin routes call
`log_admin_action()` with their own identifiers (including the always-DB list
above), and the export endpoint records `admin.audit.export`.

`GET /audit/logs/stats` groups today's rows by these eight action-family
prefixes, matched as `action LIKE '<family>%'`: `login`, `user`, `admin`,
`config`, `approval`, `security`, `plexijoin`, `license`. This is the canonical
list of families for filters and dashboards; families with zero rows are
omitted from the response.

## Query the log through the API

### List entries

```http
GET /api/v1/admin/audit/logs?admin_id=123&action_family=user&status=success&page=1&per_page=50
```

Every filter is optional. Filters are combined with `AND` and results are
ordered by `created_at` descending.

| Parameter | Constraint | Meaning |
|---|---|---|
| `action_family` | max 64 chars | Literal prefix match on `action`; `%`, `_` and `\` are escaped before the `LIKE`. |
| `status` | max 32 chars | Exact match on `status`. |
| `admin_id` | Snowflake ID | Acting admin. |
| `target_type` | max 64 chars | Exact match: `user`, `server`, `admin`, `approval`, ... |
| `date_from`, `date_to` | epoch ms | Inclusive bounds; `0..2^63-1`, `date_to >= date_from`, window at most 366 days. |
| `page` | `1..10000`, default `1` | Page number. |
| `per_page` | `1..200`, default `50` | Page size. |

A request with no usable lower time bound is given a server-computed
`created_at >= now - max_scan_days` predicate so it cannot scan the whole
table; when `admin.audit.require_indexed_filter` is enabled it is rejected
with `400` instead. Invalid parameters produce `400`, an unavailable database
produces `503`, and other internal failures produce `500`.

Example response (64-bit `admin_id` and `target_id` are emitted as decimal
strings so JavaScript numbers cannot round them):

```json
{
  "logs": [
    {
      "id": 987654321,
      "admin_id": "123",
      "action": "user.delete",
      "target_type": "user",
      "target_id": "456",
      "details": "Reason: spam account",
      "ip_address": "203.0.113.10",
      "user_agent": "Mozilla/5.0",
      "status": "success",
      "created_at": 1704067200000,
      "timestamp": "2024-01-01T00:00:00+00:00"
    }
  ],
  "total": 1,
  "page": 1,
  "per_page": 50,
  "pages": 1
}
```

`details`, `ip_address` and `user_agent` are passed through `redact_secrets()`
on the way out. `timestamp` is the ISO-8601 UTC rendering of `created_at`.

### Today's statistics

```http
GET /api/v1/admin/audit/logs/stats
```

Counts rows since UTC midnight and returns:

```json
{
  "total_today": 12,
  "success_today": 11,
  "failed_today": 1,
  "by_action_family": {"login": 4, "user": 3}
}
```

The result is computed with one conditional-aggregate query and cached for two
seconds; host and permission gates still run on every poll.

### Export entries

```http
GET /api/v1/admin/audit/logs/export?format=csv&action_family=user&date_from=1704067200000
GET /api/v1/admin/audit/logs/export?format=json&status=failed
```

`format` is `csv` (default) or `json`; any other value is rejected. The same
filters and date-window limits apply. Exports are capped at 10,000 rows and
read in keyset pages of 500, so a single request cannot allocate an unbounded
buffer. Responses stream with an `attachment` `Content-Disposition` header
(`audit_logs.csv` or `audit_logs.json`).

Export output is deliberately stricter than the on-screen list:

- Secrets are redacted, IP literals in free text are replaced with
  `[REDACTED]`, and URL userinfo (`scheme://user:pass@host`) is masked.
  The dedicated `ip_address` column is redacted in full.
- CSV cells beginning with `=`, `+`, `-`, `@`, tab or carriage return are
  prefixed with `'` so spreadsheet software cannot evaluate them as formulas.
- CSV columns are `ID`, `Admin ID`, `Action`, `Target Type`, `Target ID`,
  `Details`, `IP Address`, `User Agent`, `Status`, `Timestamp`. JSON exports
  stringify `admin_id`, `target_id` and `target_user_id`.

Every export writes its own audit entry: action `admin.audit.export`, target
type `audit_log_export`, with a fixed reason code `admin_audit_export`. The
actor is the session-resolved admin id, never a client field, and caller-supplied
reason text is never written to the permanent log.

### In the admin panel and with SQL

In the admin UI, open **Audit Log**, filter by date, admin, action family,
target type or status, open an entry for its detail fields, and use **Export**
to download CSV or JSON. See [Admin operations](operations.md).

For direct analysis with SQLite:

```sql
SELECT id, admin_id, action, target_type, target_id, details, ip_address,
       status, datetime(created_at / 1000, 'unixepoch') AS created_at_utc
FROM admin_audit_log
WHERE created_at >= ?
ORDER BY created_at DESC
LIMIT 100;
```

Bind `?` as a lower bound in epoch **milliseconds**.

## Retention and cleanup

File logs follow the top-level `logging.*` rotation settings described above.

Database rows are not pruned automatically by the committed server code —
`admin_ui.audit.retention_days` is a documented target only. If you need a
fixed retention window, schedule your own cleanup after exporting an archive:

```sql
DELETE FROM admin_audit_log
WHERE created_at < ?;
```

Bind `?` as `now_ms - (retention_days * 24 * 60 * 60 * 1000)`. The audit API
itself exposes no write, update or delete route; the server does remove rows
for deleted admin accounts in `src/core/auth/reaper.py` (and in the self-test
cleanup), so long-term compliance archives should be exported externally.

## Compliance notes

- The actor in each row is bound to the authenticated request identity, and
  caller-supplied text is escaped before it reaches the file logger.
- Exports are attributed in the same trail, and downloadable values are
  redacted and neutralised for spreadsheets.
- [Approval workflows](approval-workflows.md) generate
  `approval_request:*` and `approval_approve` / `approval_reject` entries.
- See [Admin security](security.md) and [Admin hardening](../admin-hardening.md)
  for the wider admin surface, and [Configuration overview](../configuration.md)
  for how config keys are loaded.

## Troubleshoot audit logging

| Symptom | Check |
|---|---|
| `403` on every audit request | The `admin.audit.read` scope is missing, or the client is outside `admin_ui.host_restriction.allowed_hosts`. |
| `400` with an indexed-filter message | `admin.audit.require_indexed_filter` is enabled; pass a bounded `date_from` or another filter. |
| `400` on a date range | Bounds must be epoch ms, `date_to >= date_from`, and at most 366 days apart. |
| `503` from a list or export | `api.get_db()` returned no database; restore database connectivity. |
| Entries only in files | `admin_ui.audit.log_to_database` is `false` and the action is not in `PRIVILEGE_MUTATING_ACTIONS`. |
| Missing `target_user_id` on old rows | Older schema had no such column; the writer falls back to the nine-column `INSERT`. |
| `otp_setup` / `login` marked failed | That is the status written by `log_otp_setup()` / `log_login()` on an unsuccessful attempt. |
| Export looks truncated | The 10,000-row cap and 366-day scan window apply; narrow the filters. |
