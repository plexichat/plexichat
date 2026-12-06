# PlexiSuite

PlexiSuite is the family of client-side application experiences built on the Plexichat core platform. The core owns identity, authentication, sessions, users, conversations, servers, messaging, role-based access control, artifact identity and lifecycle, media storage, notifications, real-time transport, search, privacy, audit, and administration. Suite apps own their own product experience; they do not reimplement those shared services.

In this backend, PlexiSuite is a set of optional domains that register during normal startup. Migration `000` calls the domain schema creators, each domain's `setup()` hook mounts its routers, and capability checks gate the server and client surfaces. The authoritative summaries are `src/core/suite/README.md`, `src/core/migrations/migrations/000_initial_schema.py`, and `src/api/routes/suite/README.md`.

This page describes the backend contract that suite clients build against.

## Domains at a glance

| Domain | Capability | Backend package | REST base path | Responsibility |
| --- | --- | --- | --- | --- |
| Registry | — | `src/core/suite/registry/` | `/api/v1/suite` | Server-authoritative app catalog and universal-home feeds |
| PlexiStash | `plexistash` | `src/core/suite/stash/` | `/api/v1/suite/stash` | File, collection, version, grant, and download-ticket metadata |
| PlexiSum | `plexisum` | `src/core/suite/sum/` | `/api/v1/suite/sum` | Workbooks, bounded cell operations, snapshots, formulas |

The REST prefix is the configured API prefix, `/api/v1` by default. The suite routers are registered by `src/api/routes/__init__.py`; the domain route modules live under `src/api/routes/suite/`.

## Capabilities and error handling

A domain is reachable only when its capability is usable:

*   `_require_stash_capability()` in `src/api/routes/suite/stash/helpers.py` checks `plexistash`.
*   `_require_sum_capability()` in `src/api/routes/suite/sum/helpers.py` checks `plexisum`.
*   Both helpers fail closed with HTTP `403` and the standard envelope, for example `{"error":{"code":403,"message":"PlexiStash is unavailable","state":"..."}}`.

The capability names are declared as licensed capabilities in `src/config_defaults.py` and are also enforced by the suite gateway handlers. The catalog and home feeds in `src/api/routes/suite/registry.py` omit apps whose capability is not available, so a disabled domain does not produce dead cards.

Most domain errors use the same envelope: `400` invalid input, `401` unauthenticated, `403` unavailable or forbidden, `404` not found, `409` revision conflict, and `503` when the database is unavailable.

## Registry and universal home

All registry routes require a valid token and return capability-aware, permission-filtered data.

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/v1/suite/apps` | Capability-aware app catalog (`schemaVersion` plus `apps`) |
| `GET` | `/api/v1/suite/home/recent?limit=` | Recent personal items across artifacts, Stash, and Sum |
| `GET` | `/api/v1/suite/home/pinned?limit=` | Pinned Stash items |
| `GET` | `/api/v1/suite/home/shared?limit=` | Server-scoped shared Stash, Sum, and authorized artifact items |
| `GET` | `/api/v1/suite/home/activity?limit=` | Your entries from `suite_audit_log` |
| `GET` | `/api/v1/suite/search?q=&limit=` | Bounded metadata search across visible domains |

`limit` is `1–50` (default `24`) on home and search endpoints; `q` is required and limited to `1–200` characters. Shared feeds check `artifact.view` per server and merge results in a bounded sort. The feeds intentionally exclude non-suite artifact types such as voice calls, uploads, raw files, and transcripts.

```bash
curl -sS "$SERVER/api/v1/suite/apps" \
  -H "Authorization: Bearer $TOKEN"
```

## PlexiStash

PlexiStash is a metadata and authorization service, not a file store. It manages items (files, links, notes, shortcuts), collections, versions, grants, share links, and short-lived download tickets. Binary content stays in the media subsystem; the manager never accepts a filesystem path and never stores file bytes, only opaque media object IDs (`src/core/suite/stash/README.md`).

Authorization is evaluated in a fixed order: authenticate the session, resolve the opaque item ID, check ownership and explicit grants, resolve server-role grants for server-scoped items, apply inherited grants and revocations, validate expiring and shared-link state, apply deletion and version state, then record security-sensitive actions in the audit stream. Every metadata, preview, download, share, version, and mutation route rechecks authorization inside the manager.

Common operations:

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/v1/suite/stash/items?limit=&offset=&search=&scope=` | List visible items (`limit` `1–100`, default `50`) |
| `POST` | `/api/v1/suite/stash/items` | Create an item; no filesystem path is accepted |
| `GET` | `/api/v1/suite/stash/items/{item_id}` | Read an item |
| `PATCH` | `/api/v1/suite/stash/items/{item_id}` | Update an item |
| `DELETE` | `/api/v1/suite/stash/items/{item_id}` | Soft-delete an item (`204`) |
| `POST` | `/api/v1/suite/stash/items/{item_id}/versions` | Create a version |
| `POST` | `/api/v1/suite/stash/items/{item_id}/grants` | Grant access to a user |
| `POST` | `/api/v1/suite/stash/items/{item_id}/download-ticket?ttl_seconds=` | Issue a one-use ticket (`ttl_seconds` `1–300`, default `300`) |
| `POST` | `/api/v1/suite/stash/download-ticket/redeem` | Redeem a ticket; authorization is rechecked at use time |
| `POST` | `/api/v1/suite/stash/items/{item_id}/share-links` | Create an opaque share link; the token is returned once |
| `GET` | `/api/v1/suite/stash/collections?server_id=` | List collections |

Uploads accept base64 bytes and enforce `MAX_UPLOAD_ENCODED_LEN = 70_000_000` and `MAX_UPLOAD_DECODED_BYTES = 50 * 1024 * 1024` before reaching the media store. IDs are parsed through the shared ASCII-only snowflake gate. Signed media URLs are bound to the ticket's remaining lifetime, so a redeemed ticket cannot outlive its own expiry.

Background cleanup removes soft-deleted items and expired tickets. Its defaults are `artifacts.plexistash.cleanup_interval_minutes: 60` and `artifacts.plexistash.retention_days: 30` (`src/core/suite/stash/README.md`).

## PlexiSum

PlexiSum is a workbook engine. Each workbook is an independent `.plexisum` file containing a SQLite database, stored through the configured media adapter (local filesystem or S3). The main database holds only identity, ownership, ACLs, snapshots, revision metadata, and the durable operation log — never workbook cells (`src/core/suite/sum/README.md`).

The main database uses seven suite tables for this domain: `sum_workbooks`, `sum_grants`, `sum_range_permissions`, `sum_snapshots`, `sum_operations`, `sum_features`, and `sum_revision_blobs`. Inside a workbook file are the sheet, row, column, cell, packed segment, and statistics tables used for bounded viewport reads. The container has a 16-byte header (`PXSM`, format version, compression flag, reserved bytes), a zstd-compressed (or raw) SQLite payload, and a 32-byte SHA-256 footer over the uncompressed payload (`src/core/suite/sum/container.py`).

### Writes and revision compare-and-swap

A cell write is an idempotent operation envelope: `operation_id`, `operation_type`, `base_revision`, and `cells` (`src/api/schemas/sum.py`). `operation_id` makes retries safe; `base_revision` is checked against the workbook's current revision. A stale revision produces HTTP `409`, and the client must replay operations after its revision and rebase. Accepted operations are recorded in `sum_operations` before the in-memory copy changes, then coalesced into immutable revision blobs.

Valid `operation_type` values are `set_cell`, `clear_cell`, `set_format`, `insert_rows`, `delete_rows`, `insert_columns`, and `delete_columns`. Each cell needs numeric `row` and `column`; `set_cell` also uses `value_type`, `value`, and optional `formula` and `style`. A request carries 1–2000 cells — send bounded batches, not one request per cell.

Create a workbook, read a viewport, then write a cell:

```bash
# Create a personal workbook (201 Created; capture the returned ID and revision).
curl -sS "$SERVER/api/v1/suite/sum/workbooks" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"title":"Sales Q1","scope":"personal","template":false}'

# Read a bounded viewport from sheet $SHEET_ID in workbook $WORKBOOK_ID.
curl -sS "$SERVER/api/v1/suite/sum/workbooks/$WORKBOOK_ID/sheets/$SHEET_ID/viewport?row_start=0&row_end=50&column_start=0&column_end=20" \
  -H "Authorization: Bearer $TOKEN"

# Apply a single cell write at revision $REVISION from the viewport response.
curl -sS "$SERVER/api/v1/suite/sum/workbooks/$WORKBOOK_ID/sheets/$SHEET_ID/operations" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"operation_id\":\"op-1\",\"operation_type\":\"set_cell\",\"base_revision\":$REVISION,\"cells\":[{\"row\":0,\"column\":0,\"value_type\":\"text\",\"value\":\"Hello\"}]}"
```

Other useful endpoints include `POST /workbooks/{id}/sheets`, `POST /workbooks/{id}/snapshots`, `GET /workbooks/{id}/operations?after_revision=&limit=` for replay, `GET`/`POST /workbooks/{id}/file` for the `.plexisum` file, `GET`/`POST .../csv`, and the grants, range-permission, validation, conditional-format, comment, and presence routes listed in `src/api/routes/suite/README.md`.

### Formulas

The server exposes a bounded formula evaluator (`src/core/suite/sum/formulas.py`) with cycle detection, cross-sheet references, and lazy evaluation. Its language is parity-tested against the client engine through `src/tests/suite/formula_parity_cases.json` and `src/tests/suite/test_sum_cross_engine.py`. The server engine deliberately implements a compact subset: advanced statistical, regression, dynamic-array, and volatile functions are `#NAME?` here, and deterministic answers are preferred over unbounded work.

### Operational bounds

Constants in `src/core/suite/sum/_shared.py`:

| Constant | Value | Purpose |
| --- | --- | --- |
| `SUM_FLUSH_MAX_OPS` | `25` | Unflushed operations before a forced flush |
| `SUM_FLUSH_MAX_MS` | `2000` | Age of the oldest unflushed operation before a flush |
| `SUM_SESSION_MAX_ENTRIES` | `32` | Live in-memory workbook copies per process |
| `WORKBOOK_CACHE_MAX_ENTRIES` | `32` | Cached workbook files per process |
| `WORKBOOK_CACHE_MAX_BYTES` | `256 MB` | Memory cap for cached workbook files |
| `MAX_SNAPSHOTS_KEPT` | `50` | Snapshots retained before garbage collection |
| `REVISION_KEEP_COUNT` | `5` | Immutable revision blobs retained per workbook |
| `MAX_CSV_ROWS` / `MAX_CSV_COLUMNS` | `10,000` / `100` | CSV import limits |
| `PRESENCE_TTL_SECONDS` | `30` | Presence heartbeat expiry |

Viewports, replay, and listing routes are paginated or range-bounded; the viewport `filters` query parameter is JSON-encoded and capped at 8 KiB (`src/api/routes/suite/sum/operations.py`).

## Real-time fabric

Live collaboration uses the gateway's real-time fabric opcodes (`src/api/websocket/opcodes.py`):

| Opcode | Name | Direction |
| --- | --- | --- |
| `60` | `ARTIFACT_SUBSCRIBE` | Client → server |
| `61` | `ARTIFACT_UNSUBSCRIBE` | Client → server |
| `62` | `ARTIFACT_OP` | Client → server |
| `63` | `ARTIFACT_SYNC` | Server → client |
| `64` | `SUM_SUBSCRIBE` | Client → server |
| `65` | `SUM_UNSUBSCRIBE` | Client → server |
| `66` | `SUM_OP` | Client → server → clients |
| `67` | `SUM_SYNC` | Server → client |

`SUM_SUBSCRIBE` validates the workbook ID, checks Sum authorization and the `plexisum` capability, registers the subscription, and pushes `SUM_SYNC` with the current revision and replay after a base revision. `SUM_OP` validates the same envelope as REST, applies it through `SumManager`, relays it to other subscribers, and responds with `SUM_SYNC` on a revision conflict so the sender can rebase. `SUM_SYNC` is server-push only. Durable writes always go through the same idempotent operation envelope and permission checks as REST (`src/api/websocket/handlers/sum.py`). The `SUMS` intent (`1 << 21`) gates `WORKBOOK_UPDATE`, `SUM_OPERATION`, and `SUM_PRESENCE` events. See [Gateway opcodes](../websocket/opcodes.md#real-time-fabric-artifacts-and-plexisum) and the [WebSocket client guide](../client-development/websocket.md).

## Extend the suite

1.  Add the handler to the appropriate module under `src/api/routes/suite/`.
2.  Add request and response models in `src/api/schemas/stash.py` or `src/api/schemas/sum.py`, with bounded field lengths.
3.  Gate the route with `_require_stash_capability()` or `_require_sum_capability()` when it touches licensed state.
4.  Recheck authorization inside the manager call, not only in the router, and keep pagination bounded.
5.  Add schema changes to the domain's `schema.py`, which migration `000` invokes during startup.

## Related documentation

*   [Plexichat API reference](../api/index.md)
*   [Gateway opcodes](../websocket/opcodes.md)
*   [WebSocket client guide](../client-development/websocket.md)
*   [Artifacts](../features/artifacts.md)
*   [Permissions and roles](../end-user/permissions.md)
