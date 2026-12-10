# PlexiSuite backend domains

PlexiSuite is the family of client-side application experiences built on the
Plexichat core platform. Plexichat owns identity, authentication, sessions,
users, conversations, RBAC, artifact identity, media storage, notifications,
realtime transport, search, privacy, audit, and administration. The suite apps
own their product experiences on top of that shared foundation.

These domains register during normal startup: `src/server/initializer.py` calls
their `setup()` hooks, and `create_api_router()` mounts their routers
(`src/api/routes/__init__.py`). Migration `000` orchestrates their schema
creators. Capability checks (`plexisum` / `plexistash`) gate the domain routes.

## Packages

### `registry`

Server-authoritative app manifests and universal-home capability projections.

### `stash`

Drive-like file and collection metadata, versions, grants, and
permission-checked download tickets.

### `sum`

PlexiSum workbooks. Workbook cell data lives in independent `.plexisum` SQLite
files stored through the media adapter; the main database holds only metadata,
ACL, snapshots, and the durable operation log. Includes a bounded server-side
formula evaluator.
