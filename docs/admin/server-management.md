# Manage servers

Server administration uses two separate surfaces with two separate permission vocabularies:

- **Per-server management** goes through the public Servers API at `/api/v1/servers`, authorised by server-scoped permissions such as `servers.manage`, `servers.delete`, `members.ban`, `bans.view`, or `server.automod`. See [Servers API](../api/servers.md) and [Permissions](../end-user/permissions.md).
- **Platform-wide administration** goes through the admin JSON API at `/api/v1/admin`, authorised by admin scopes such as `admin.moderation.bans`, `reports.read`, `reports.action`, `automod.read`, or `admin.audit.read`. See [Admin API](../api/admin.md).

The standalone admin panel is the server-rendered UI under `admin_ui.path` (default `/admin`); it serves the dashboard and migration pages, and it has no server-management screens. The admin router also declares no `/admin/servers/*` route family.

## The `servers.*` platform scopes

`src/core/admin/permissions.py` defines the platform scopes `servers.read`, `servers.edit`, `servers.delete`, and `servers.transfer`, and `servers.delete` is listed in `APPROVAL_REQUIRED_ACTIONS`. No admin route checks these scopes, so holding one grants no server access by itself. The server-permission catalogue uses overlapping names (for example `servers.manage` and `servers.delete`) but is a different system checked by the public server routes. Do not rely on an admin platform scope to manage a server.

## View and edit servers

Use the public API with your user token and the server permissions your role grants:

- List the servers you belong to, read one server, and update or delete it from the [Servers API](../api/servers.md) (`servers.manage` for settings, `servers.delete` for deletion, plus ownership/hierarchy rules).
- Channels, members, roles, bans, invites, webhooks, and per-server AutoMod are also public-API resources there.
- Being an admin does not bypass server permissions. To act on a server you must be a member with the required server permission, and you cannot act on someone ranked at or above you.

Platform-wide moderation below is different: it targets users or servers from outside the server permission model, and it needs the admin scopes shown.

## Platform-wide moderation

Router: `src/api/routes/admin/moderation.py`.

| Method | Path | Scope | Purpose |
|---|---|---|---|
| `GET` | `/blocked-users` | `blocked_users.read` | List platform-wide blocked users |
| `POST` | `/blocked-users` | `admin.moderation.bans` | Block a user platform-wide |
| `DELETE` | `/blocked-users/{user_id}` | `admin.moderation.bans` | Unblock a user |
| `GET` | `/reports`, `/reports/counts` | `reports.read` | Enhanced report queue |
| `GET` | `/hash-reports`, `/hash-reports/counts` | `reports.read` | Hash reports |
| `GET` | `/message-reports`, `/message-reports/counts` | `reports.read` | Message reports |
| `GET` | `/user-reports`, `/user-reports/counts` | `reports.read` | User reports |
| `POST` | `/hash-reports/{report_id}/review` | `reports.action` | Review a hash report |
| `POST` | `/message-reports/{report_id}/review` | `reports.action` | Review a message report |
| `POST` | `/user-reports/{report_id}/review` | `reports.action` | Review a user report |
| `GET` | `/blocked-hashes` | `blocked_hashes.read` | List blocked content hashes |
| `POST` | `/blocked-hashes` | `admin.moderation.hashes` | Block a hash |
| `DELETE` | `/blocked-hashes/{hash_value}` | `admin.moderation.hashes` | Unblock a hash |
| `GET` | `/automod/rules?server_id=...` | `automod.read` | Read a server's AutoMod rules |
| `POST` | `/automod/rules` | `admin.moderation.rules` | Create a rule on any server |
| `PATCH` | `/automod/rules/{rule_id}` | `admin.moderation.rules` | Update a rule |
| `DELETE` | `/automod/rules/{rule_id}` | `admin.moderation.rules` | Delete a rule |
| `GET` | `/automod/config` | `automod.read` | Read the global AutoMod config |
| `PUT` | `/automod/config` | `admin.moderation.config` | Update the global AutoMod config |

Ban and unban of a *server* member from the admin surface is not a server ban: `POST /blocked-users` blocks the user platform-wide. The per-server ban routes live in the public API ([Servers API](../api/servers.md)).

## Handle reports

1. Read the queue with `GET /api/v1/admin/reports` or the per-type list endpoints (`reports.read`).
2. Review the content and context.
3. Review the report with one of `POST /api/v1/admin/hash-reports/{report_id}/review`, `POST /api/v1/admin/message-reports/{report_id}/review`, or `POST /api/v1/admin/user-reports/{report_id}/review` (`reports.action`).

There is no `reports.resolve` scope; `reports.action` is the review scope.

## Manage AutoMod and blocked content

- Read rules per server with `GET /api/v1/admin/automod/rules?server_id=<id>` (`automod.read`).
- Create, update, and delete rules with `admin.moderation.rules`.
- Read the global config with `automod.read`; update it with `admin.moderation.config`.
- List blocked hashes with `blocked_hashes.read`; write them with `admin.moderation.hashes`.

## Audit server actions

Admin mutations are recorded in `admin_audit_log`. Query them with the `admin.audit.read` scope (set `ADMIN_BASE=/api/v1/admin` and use an admin bearer token):

```bash
curl -sS "$ADMIN_BASE/audit/logs?target_type=server&per_page=50" \
  -H "Authorization: Bearer $TOKEN"
curl -sS "$ADMIN_BASE/audit/logs/export?format=csv" \
  -H "Authorization: Bearer $TOKEN"
```

The path is `/audit/logs`, not `/audit-log`. See [Audit logging](audit-logging.md).

## Troubleshoot

### A server does not load

- Verify the server ID and that the server exists.
- Confirm you are a member of it; server access comes from membership and permissions.
- Check the API logs for errors.

### You cannot modify a server

- Check your **server** permissions, not your admin scopes (`servers.manage` for settings, `servers.delete` for deletion).
- Check hierarchy: member actions respect role ranking, and the server owner cannot be banned.
- The platform scopes `servers.read`/`servers.edit`/`servers.delete`/`servers.transfer` are not checked by any admin route; having them changes nothing.
- If an admin moderation action is blocked, review the audit log and any approval workflow.

### Member changes do not apply

- Refresh the member list and verify the action returned success.
- Confirm `members.ban`, role hierarchy, and ownership rules in the [Servers API](../api/servers.md).

## Best practices

- **Use the right surface.** Manage a server through the Servers API with server permissions; use admin moderation for platform-wide decisions.
- **Document changes.** Admin mutations are audited; give a reason where the endpoint accepts one.
- **Review regularly.** Periodically review roles, bans, and moderation queues.
- **Back up before deletion.** Export important server data before deleting a server.
- **Least privilege.** Grant server permissions per server and admin scopes only where the platform-wide action is needed.
