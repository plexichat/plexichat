# Approval workflows

Approval workflows add a second pair of eyes to sensitive administrative actions. Instead of one admin performing a destructive operation immediately, a request is recorded and other admins vote on it. This guide explains the policy, the request lifecycle, the stored schema, and the HTTP API.

An approval is a **decision record**, not an executor. Reaching `status = "approved"` unblocks the protected action; it does not run it. The admin (or client) that attempted the action must retry the original endpoint after the decision.

## Before you begin

You need:

- An admin account with the `admin.approvals` permission. Every endpoint below checks it. The permission is declared in `PERMISSION_SCOPES` in `src/core/admin/permissions.py`; see [RBAC](rbac.md).
- Access to the `admin_ui.approval_workflows` section of your configuration file or admin panel.
- At least two admin accounts if you want real consensus. With exactly one row in `admin_users`, the built-in single-admin bypass applies (see [Single-admin deployments](#single-admin-deployments)).

The implementation is split across these files:

| Concern | Source |
|---|---|
| Action vocabulary, policy checks, audit writes | `src/core/admin/permissions.py` |
| HTTP endpoints and vote logic | `src/api/routes/admin/approvals.py` |
| Tables and indexes | `src/core/admin/schema.py` |
| Shipped defaults | `src/config_defaults.py` |

## How approvals work

```text
Admin attempts a sensitive action
        |
        v
POST /api/v1/admin/approvals/request  --> row in admin_approvals (status=pending)
        |
        v
Other admins: comment / approve / reject
        |
        v
current_approvals >= required_approvals --> status=approved (or rejected / cancelled)
        |
        v
Original action is retried by the caller and authorized by its own endpoint
```

The action itself is authorized by its normal route and permission scope. Approval workflows do not grant new permissions, and they do not bypass the permission check on the protected endpoint. Every request, vote, and decision is also written to the audit trail; see [Audit logging](audit-logging.md).

## Configure approval workflows

Set the options under `admin_ui.approval_workflows` in `config.yaml`:

```yaml
admin_ui:
  approval_workflows:
    enabled: true
    single_admin_bypass: true
    require_approval_for:
      - users.force_purge
      - users.delete
      - servers.delete
    approval_required_admins: 2
    approval_timeout_hours: 48
```

These are the shipped defaults in `src/config_defaults.py`.

| Option | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | boolean | `true` | Turn workflow handling on. The core helper `check_approval_required` treats a *missing* key as `false` (fail closed); the shipped configuration sets it to `true`. |
| `single_admin_bypass` | boolean | `true` | Skip approval when `admin_users` contains exactly one admin. |
| `require_approval_for` | list of strings | `["users.force_purge", "users.delete", "servers.delete"]` | Extra action names that require approval. The built-in list described below is **always** enforced and cannot be removed here. |
| `approval_required_admins` | integer | `2` | Number of distinct admins whose approval moves a request to `approved`. Stored per row as `required_approvals` when the request is created. |
| `approval_timeout_hours` | integer | `48` | Lifetime of a request. `expires_at` is set to creation time plus this many hours. |

Two notes about configuration:

- `require_approval_for` only **adds** actions. `is_approval_required_action` in `src/core/admin/permissions.py` returns `true` for any action in the built-in `APPROVAL_REQUIRED_ACTIONS` set regardless of this list. To cover more operations, add their route-level action names, for example:

  ```yaml
  admin_ui:
    approval_workflows:
      require_approval_for:
        - users.force_purge
        - users.delete
        - servers.delete
        - config.security
        - admin.roles
  ```

- The shipped defaults also contain `admin_ui.approval_workflows.auto_approve_after_hours: 72`. Nothing in the approval workflow reads that key: it does not auto-approve anything and can be left at its default. Do not confuse it with `dsar.auto_approve_after_hours`, which is a separate DSAR setting.

Host restrictions from `admin_ui.host_restriction` apply to every endpoint (default allowed hosts: `127.0.0.1`, `localhost`, `::1`). See the [configuration overview](../configuration.md).

## Actions that always require approval

These names come from `APPROVAL_REQUIRED_ACTIONS` in `src/core/admin/permissions.py` and are enforced even if `require_approval_for` is empty:

| Action | What it protects |
|---|---|
| `users.force_purge` | Force-purging user accounts |
| `users.delete` | Deleting user accounts |
| `servers.delete` | Deleting servers |
| `config.security` | Modifying security configuration |
| `admin.roles` | Modifying admin roles |
| `migrations.run` | Running a database migration |
| `migrations.rollback` | Rolling back a database migration |
| `migrations.apply_all` | Applying all pending migrations |
| `migrations.emergency_override` | Minting an emergency migration delay-bypass token |
| `search.reindex` | Full search reindex (mass message decryption) |
| `artifacts.force_delete` | Force-deleting artifacts across every server |

Use one of these exact strings as `action_type` when creating a request through the API.

## Review the request lifecycle

### Create a request

Requests are created through `POST /api/v1/admin/approvals/request`. The route:

1. Requires `admin.approvals` and a valid admin bearer token.
2. Recomputes `is_approval_required_action`. For the built-in actions, a request is still created when `enabled` is `false`; for non-built-in actions, `enabled: false` and a non-matching action both return `success: true` without creating a row.
3. Applies `single_admin_bypass` by counting rows in `admin_users`.
4. Inserts an `admin_approvals` row with `status = 'pending'`, `current_approvals = 0`, `required_approvals` from `approval_required_admins`, and `expires_at = now_ms + (approval_timeout_hours * 3_600_000)`.
5. Invalidates the cached approval list, writes an `approval.request` audit entry, and records an `approval_requested` system alert for the Alerts tab.

The core helper `check_approval_required` in `src/core/admin/permissions.py` implements the same gate for core callers. It also lets a holder of the `*` permission bypass approval, and it creates the row via `_create_approval_request`. The HTTP route above is the production entry point for admin clients.

### Discuss and vote

Admins with `admin.approvals` can approve, reject, comment on, or cancel a request. The route enforces:

- **No self-approval:** the requester's admin id cannot approve their own request (`403`).
- **One vote per admin:** `approved_by` is a JSON list of admin ids; a repeat vote is rejected (`400`).
- **Pending and unexpired only:** approval and rejection are refused with `400` once `expires_at` has passed or the row is no longer `pending`.
- **Atomic consensus:** the vote is a single conditional `UPDATE` guarded on status, expiry, and the previous `approved_by` value. A concurrent vote that wins the race causes a re-read and retry (up to five attempts); a persistent conflict returns `409`.
- When `current_approvals + 1 >= required_approvals`, the row is set to `approved`; otherwise it stays `pending`.

A rejection sets `status = 'rejected'` and stores `rejected_by` plus `rejection_reason`. Cancellation sets `status = 'cancelled'` and is limited to the requester or a super admin holding `*`.

Expired requests are **not** rewritten to an `expired` status. They remain `pending` in storage, but every approval and rejection is blocked at write time by the `expires_at` guard. Clean them up like any other closed request.

### Execute the protected action

After the row is `approved`, retry the original operation through its own endpoint. The approval service does not call it for you, and approval alone never replaces the underlying permission check. Decisions appear in the audit log as `approval.approve`, `approval.reject`, `approval.cancel`, and `approval.comment`; the vote actions that mutate privileges are also forced to the database audit table via `PRIVILEGE_MUTATING_ACTIONS`.

## Review the database schema

Defined in `src/core/admin/schema.py`. All timestamps are Unix epoch **milliseconds**.

```sql
CREATE TABLE IF NOT EXISTS admin_approvals (
    id INTEGER PRIMARY KEY,
    requested_by INTEGER NOT NULL,
    action_type TEXT NOT NULL,
    target_type TEXT,
    target_id INTEGER,
    action_details TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    required_approvals INTEGER NOT NULL DEFAULT 2,
    current_approvals INTEGER NOT NULL DEFAULT 0,
    approved_by TEXT,
    rejected_by INTEGER,
    rejection_reason TEXT,
    expires_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_approval_comments (
    id INTEGER PRIMARY KEY,
    approval_id INTEGER NOT NULL,
    admin_id INTEGER NOT NULL,
    comment TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (approval_id) REFERENCES admin_approvals(id) ON DELETE CASCADE
);
```

Details worth knowing:

- `status` values actually written by the API are `pending`, `approved`, `rejected`, and `cancelled`. There is no `expired` transition.
- `approved_by` is stored as a JSON array of admin ids in a `TEXT` column. The serializer also accepts legacy CSV/integer values when reading older rows.
- `id`, `requested_by`, `target_id`, and `rejected_by` are 64-bit snowflakes. JSON responses emit them as decimal strings so JavaScript clients do not round them above 2^53.
- Indexes: `idx_admin_approvals_requested`, `idx_admin_approvals_status`, `idx_admin_approvals_status_created`, `idx_admin_approvals_action`, `idx_admin_approvals_target`, `idx_admin_approvals_expires`, and `idx_admin_approval_comments_approval`.

## Use the approval API

All routes are under the admin router path (default `/admin`) mounted at the API prefix (default `/api/v1`), so the examples use `/api/v1/admin/...`. Authenticate with an admin bearer token:

```http
Authorization: Bearer YOUR_ADMIN_TOKEN
```

Successful mutations return `{"success": true, "message": "..."}`. Errors use the standard error envelope with an `error.code` and `error.message`.

### Create a request

```bash
curl -X POST 'https://plexichat.example/api/v1/admin/approvals/request' \
  -H 'Authorization: Bearer YOUR_ADMIN_TOKEN' \
  -H 'Content-Type: application/json' \
  -d '{
        "action_type": "users.force_purge",
        "target_type": "user",
        "target_id": "123456789012345678",
        "action_details": "Spam account, multiple reports"
      }'
```

Field limits: `action_type` 100 characters, `target_type` 50, `action_details` 1000. `target_id` is optional and accepts a snowflake string.

### List requests

```bash
curl -G 'https://plexichat.example/api/v1/admin/approvals' \
  -H 'Authorization: Bearer YOUR_ADMIN_TOKEN' \
  --data-urlencode 'status=pending' \
  --data-urlencode 'action_type=users.force_purge' \
  --data-urlencode 'limit=100' \
  --data-urlencode 'offset=0'
```

`limit` defaults to `100` (range 1–500) and `offset` to `0` (maximum 1,000,000). The response is `{"approvals": [...]}`. The rendered list is cached briefly and invalidated whenever a request is created or decided.

### Get a request

```http
GET /api/v1/admin/approvals/{approval_id}
```

Returns `404` when the id does not exist.

### Approve

```bash
curl -X POST 'https://plexichat.example/api/v1/admin/approvals/123456789012345678/approve' \
  -H 'Authorization: Bearer YOUR_ADMIN_TOKEN'
```

No request body is used. A successful vote returns `Approval recorded`.

### Reject

```bash
curl -X POST 'https://plexichat.example/api/v1/admin/approvals/123456789012345678/reject' \
  -H 'Authorization: Bearer YOUR_ADMIN_TOKEN' \
  -H 'Content-Type: application/json' \
  -d '{"decision": "reject", "reason": "Insufficient evidence"}'
```

The `decision` field is required and must be `approve` or `reject`; this endpoint requires `reject`. `reason` is optional (maximum 500 characters).

### Cancel

```http
DELETE /api/v1/admin/approvals/{approval_id}
```

Only the requester or a holder of `*` can cancel another admin's pending request. A concurrent decision produces `409`; retry with a fresh read.

### Comment

```bash
curl -X POST 'https://plexichat.example/api/v1/admin/approvals/123456789012345678/comments' \
  -H 'Authorization: Bearer YOUR_ADMIN_TOKEN' \
  -H 'Content-Type: application/json' \
  -d '{"comment": "Reviewed the reports; purge is justified."}'
```

```bash
curl -G 'https://plexichat.example/api/v1/admin/approvals/123456789012345678/comments' \
  -H 'Authorization: Bearer YOUR_ADMIN_TOKEN' \
  --data-urlencode 'limit=200' \
  --data-urlencode 'offset=0'
```

Comments are 1–1000 characters. The list defaults to `200` items (maximum 500) with `offset` up to 1,000,000.

## Single-admin deployments

With `single_admin_bypass: true` and exactly one row in `admin_users`, both the HTTP route and the core helper skip approval creation and let the action proceed. This keeps first-boot and small deployments usable.

If you require consensus for every sensitive action, add a second admin and set `single_admin_bypass: false`. Keep in mind that holders of `*` bypass the core helper's approval check, so a super admin can still act without waiting in that path.

## Follow best practices

- Give reviewers enough context in `action_details`; they see the action name, target, and whatever text you provide.
- Set `approval_required_admins` to the number of independent reviewers you actually have. A value higher than the number of eligible admins leaves requests permanently pending.
- Keep `approval_timeout_hours` short enough that stale requests do not accumulate, and review the queue regularly.
- Use comments to record why a decision was made; they are separate from the audit entry.
- Do not rely on `admin_ui.approval_workflows.auto_approve_after_hours`; it is not read by this workflow.

## Troubleshoot approval workflows

### No request is created

- Confirm the acting admin has `admin.approvals` and a valid bearer token.
- Check `admin_ui.approval_workflows.enabled`, the action name, and `single_admin_bypass` (one admin means no request).
- Verify the action is either in the built-in set or listed in `require_approval_for`.

### A vote is rejected

- `403` means the requester tried to approve their own request.
- `400` means the request is no longer `pending`, has expired, or the admin has already voted.
- `409` means another vote or decision landed at the same time; re-read the row and retry. Expired rows cannot be approved or rejected, even if they still show `status: "pending"`.

### The protected action did not run

Approval does not execute it. Check that `status` is `approved` and `current_approvals >= required_approvals`, then retry the original endpoint with the underlying permission.

### Requests expire too quickly

Increase `approval_timeout_hours`. In-app `approval_requested` alerts are recorded when requests are created; delivery failures are best-effort and do not block the workflow.

## Related documentation

- [RBAC](rbac.md) — permission scopes, roles, and the `*` super-admin permission.
- [Audit logging](audit-logging.md) — where approval decisions are recorded and how to export them.
- [Configuration overview](../configuration.md) — where to set `admin_ui.approval_workflows`.
