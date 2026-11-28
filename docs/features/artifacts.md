# Artifacts

Artifacts are durable, first-class records attached to Plexichat conversations. They cover voice-call recordings and transcripts, uploaded files, collaborative whiteboards, PlexiScribe documents, PlexiScript code files, PlexiStash vault items, and PlexiSum workbooks. Every artifact is a row in the `artifacts` table with a Snowflake ID, an owning conversation/channel/server, an author, a type, a status, and a JSON `payload` holding type-specific data.

The `artifacts` package (`src/core/artifacts/`) owns the schema, domain models, repository, and manager. HTTP routes live in `src/api/routes/artifacts/` and `src/api/routes/admin/artifacts.py`; the real-time fabric lives in `src/api/websocket/`; voice lifecycle wiring lives in `src/core/voice/` and `src/core/artifacts/voice_calls.py`. See the [module reference](../../src/core/artifacts/README.md) for the code-level inventory.

> Defaults in this page come from `get_artifacts_defaults()` in [`src/config_defaults_artifacts.py`](../../src/config_defaults_artifacts.py), which is what the server actually loads. The generated example in the [Default configuration reference](../default-config.md) can differ; where it does, the code is authoritative.

## Contents

- [License features and evaluation mode](#license-features-and-evaluation-mode)
- [Configuration](#configuration)
- [Data model and storage](#data-model-and-storage)
- [Core manager](#core-manager)
- [Voice calls and transcription](#voice-calls-and-transcription)
- [Retention](#retention)
- [Capabilities](#capabilities)
- [REST API](#rest-api)
- [Real-time fabric](#real-time-fabric)
- [Federation (PlexiJoin)](#federation-plexijoin)
- [DSAR and privacy](#dsar-and-privacy)
- [Admin panel](#admin-panel)
- [CLI and operations](#cli-and-operations)
- [Runnable examples](#runnable-examples)
- [Related documentation](#related-documentation)

## License features and evaluation mode

License features are declared in `ARTIFACTS_LICENSE_FEATURES` ([`src/config_defaults.py`](../../src/config_defaults.py)) and checked at runtime with `utils.licensing.has_feature(name, default=False)`.

| Feature | Gates |
| --- | --- |
| `artifacts` | Master switch for the whole subsystem. |
| `artifacts_whiteboard` | Live whiteboard artifacts (`artifacts.whiteboard`). |
| `voice_transcription` | Automatic voice-call transcription (`artifacts.voice.transcription`). |
| `plexiscribe` | Collaborative document editor (`artifacts.plexiscribe`). |
| `plexiscript` | Collaborative code editor (`artifacts.plexiscript`). |
| `plexistash` | PlexiStash vault (`artifacts.plexistash`). |
| `plexisum` | PlexiSum workbooks (`artifacts.plexisum`). |

`voice_recording` is a *capability*, not a license feature: it is controlled by `artifacts.voice.allow_recording`.

**Evaluation mode.** With `artifacts.evaluation.enabled: true`, an unlicensed Suite/artifact feature is usable in the `evaluation` capability state instead of being refused. Content created in that state is ephemeral: `evaluation_ttl_days()` supplies a default retention window of `ttl_days` (default 30) when the master `artifacts` license is absent. A licensed deployment keeps its normal retention policy. Not every gate accepts evaluation: voice-call artifact creation and the transcription worker both require the `artifacts` / `voice_transcription` capability to be exactly `available`. See [Capabilities](#capabilities).

## Configuration

All settings live under the top-level `artifacts` key. The following block matches the code defaults (abbreviated only where the allow-lists are long; the full lists are in [`src/config_defaults_artifacts.py`](../../src/config_defaults_artifacts.py)).

```yaml
artifacts:
  enabled: true
  default_retention_days: null          # null = never expire
  evaluation:
    enabled: false
    ttl_days: 30
  allow_per_server_override: true
  max_artifact_size_mb: 200             # bounded to 1..10240 when used
  plexiscribe:
    enabled: true
    licensed_feature: plexiscribe
    max_document_size_mb: 100
    max_participants: 50
    native_format_version: 1
  plexiscript:
    enabled: true
    licensed_feature: plexiscript
    max_file_size_kb: 2048
    max_participants: 50
    allowed_languages:
      [python, javascript, typescript, json, markdown, go, rust, sql, yaml,
       html, css, cpp, c, java, ruby, php, bash, lua, swift, kotlin, scala,
       r, dart, graphql, dockerfile, makefile, toml, ini, protobuf, xml,
       csv, conf]
    allowed_extensions: [".py", ".js", ".ts", ".json", ".md", ".go", ".rs", ".sql",
      ".yaml", ".yml", ".html", ".htm", ".css", ".scss", ".less", ".cpp", ".c",
      ".h", ".hpp", ".java", ".rb", ".php", ".sh", ".bash", ".lua", ".swift",
      ".kt", ".scala", ".r", ".dart", ".graphql", ".dockerfile", ".makefile",
      ".toml", ".ini", ".proto", ".xml", ".csv", ".txt", ".env", ".cfg",
      ".conf", ".gitignore", ".editorconfig"]
    blocked_extensions: [".exe", ".dll", ".dmg", ".pkg", ".bin", ".wasm",
      ".so", ".o", ".a", ".class", ".jar", ".pyc", ".pyo", ".elf"]
  plexistash:
    enabled: true
    licensed_feature: plexistash
    cleanup_interval_minutes: 60
    retention_days: 30
  plexisum:
    enabled: true
    licensed_feature: plexisum
  whiteboard:
    enabled: true
    licensed_feature: artifacts_whiteboard
    max_participants: 50
    persist_ops: true
    op_rate_per_sec: 30
    native_format_version: 2
  voice:
    allow_recording: true
    recording:
      output_dir: ~/.plexichat/data/recordings
      max_duration_minutes: 120
      format: webm
    transcription:
      provider: local_whisper      # active only when enabled AND backend available
      enabled: false
      auto_transcribe: false
      language: auto
      diarize: false
      model_size: base
      whisper_probe_on_startup: true
      openai_api_key: ${OPENAI_API_KEY:-}
      azure_key: ${AZURE_SPEECH_KEY:-}
      max_audio_minutes: 120
    transcript_retention_days: null
  retention:
    run_cleanup_interval_minutes: 60   # 0 disables the scheduled job
    purge_expired: true
    suite_deleted_retention_days: 30
```

### Top-level keys

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Master switch for artifacts. |
| `default_retention_days` | `null` | Global lifetime in days; `null` means no automatic expiry. |
| `evaluation` | `enabled: false`, `ttl_days: 30` | License-free evaluation fallback and its auto-delete window. |
| `allow_per_server_override` | `true` | Allow a `server_artifact_settings` row to override retention. |
| `max_artifact_size_mb` | `200` | Cap applied when converting an upload into an artifact. |

### Suite apps

`plexiscribe`, `plexiscript`, `plexistash`, and `plexisum` each have `enabled` and `licensed_feature` keys; the document/code editors additionally expose size and participant limits, and PlexiScript declares `allowed_languages`, `allowed_extensions`, and `blocked_extensions`. The whiteboard block has `enabled`, `licensed_feature`, `max_participants`, `persist_ops`, `op_rate_per_sec`, and `native_format_version`. Suite apps share the workspace validation constants in [`src/core/suite/boundaries.py`](../../src/core/suite/boundaries.py) (see [Suite workspace bounds](#suite-workspace-bounds)).

### Voice and transcription

`voice.allow_recording` gates recording: when `false`, `mark_recorded(call_id, True)` is clamped to `false`. Transcription is off until `enabled` is explicitly `true`; `provider` selects `local_whisper`, `openai`, or `azure`; `max_audio_minutes` (default 120) is a soft cap enforced by the worker, which skips a call whose duration exceeds it. Provider details live in the [transcription module reference](../../src/core/artifacts/transcription/README.md).

**Environment variables.** The config loader expands `${VAR}` and `${VAR:-default}` placeholders. The transcription keys use `OPENAI_API_KEY` and `AZURE_SPEECH_KEY`. There are no `ARTIFACTS_*` deployment environment overrides in this repository; license features come from the license document via `utils.licensing`, not from an `ARTIFACTS_LICENSE_FEATURES` environment variable.

## Data model and storage

### Tables

Created idempotently by `create_tables()` in [`src/core/artifacts/schema.py`](../../src/core/artifacts/schema.py) (migration `000_initial_schema` calls it; migration `002_artifact_rev` adds the `rev` column).

| Table | Purpose and key columns |
| --- | --- |
| `artifacts` | Central record. `id` (Snowflake INTEGER PK), `conversation_id`, `channel_id`, `server_id`, `author_id`, `artifact_type`, `title`, `summary`, `status` (default `completed`), `recorded`, `has_transcript`, `payload` (JSON TEXT), `retention_policy`, `expires_at` (ms, `NULL` = never), `license_feature`, `rev` (default 0), `created_at`, `updated_at`. Indexes include `(conversation_id)`, `(server_id)`, `(author_id)`, `(artifact_type)`, `(created_at)`, composite `(created_at, id)`, `(expires_at)`, `(conversation_id, created_at)`, and `(author_id, created_at)`. |
| `voice_calls` | Call metadata linked by `artifact_id`: `id`, `conversation_id`, `channel_id`, `server_id`, `initiator_id`, `started_at`, `ended_at`, `duration_seconds`, `recorded`, `transcript_artifact_id`, `consented_participants` (JSON list), `participant_count`, timestamps. Indexed on `artifact_id`, `conversation_id`, `server_id`. |
| `artifact_ops` | Append-only operation log: `id` (`INTEGER PRIMARY KEY AUTOINCREMENT`), `artifact_id`, `seq`, `op_type`, `actor_id`, `data` (JSON TEXT), `created_at`, with `UNIQUE(artifact_id, seq)` and indexes on `artifact_id` and `(artifact_id, seq)`. |
| `server_artifact_settings` | Per-server retention override: `server_id` (`UNIQUE`), `retention_days`, timestamps. Written by `POST /api/v1/admin/artifacts/retention/server`. |
| `server_artifact_feature_settings` | Per-server feature overrides: `server_id`, `feature`, `setting_key`, `setting_value`, timestamps, `UNIQUE(server_id, feature, setting_key)`. Written by `POST /api/v1/admin/artifacts/features/{feature}`. |

All IDs are Snowflake integers except `artifact_ops.id` and the two settings tables' `id`, which are local auto-increment rows. Ordering within an artifact uses `seq`.

### Types and statuses

`ArtifactType` ([`src/core/artifacts/models.py`](../../src/core/artifacts/models.py)) has nine members: `voice_call`, `whiteboard`, `upload`, `file`, `transcript`, `future`, `plexiscribe`, `plexiscript`, `sum`. A missing persisted type maps to `FUTURE`; an unknown *string* raises `ValueError` (schema drift is surfaced, not silently relabelled). `ArtifactStatus` has `live`, `completed`, and `archived`. Boolean columns are `0`/`1` in the database and `bool` on the model; `payload` is a `dict`, `consented_participants` a `list[int]`.

### Revisions

Editor writes carry a monotonic `rev`. It used to live in `payload["rev"]`; it now lives in the dedicated `artifacts.rev` column and is enforced atomically with `UPDATE ... WHERE rev = ?` (migration `002_artifact_rev.py`). A `PATCH` that supplies a stale top-level `rev` — or a legacy payload whose `rev` is not strictly newer — returns `409`. Helpers are in [`src/core/artifacts/revision.py`](../../src/core/artifacts/revision.py).

### Payload and storage keys

`artifacts.payload` is JSON TEXT. Callers use a small set of stable keys; treat them as the storage contract for a given type:

| Key | Written by | Meaning |
| --- | --- | --- |
| `voice_call_id`, `channel_id`, `participant_count`, `participant_ids` | `VoiceCallManager.start_call` / `end_call` | Call identity and the distinct participant roster used for unanimous consent. |
| `duration_seconds` | `end_call` | Final call duration, merged into the artifact payload. |
| `recording_ref`, `recording_file_id`, `recording_file_ids`, `recording_urls` | `RecordingManager` | Where the audio lives; resolved by the transcription worker. |
| `attachment_id`, `filename`, `content_type`, `size`, `url`, `metadata` | `convert_upload_to_artifact` | Copied from an existing `msg_attachments` row. |
| `segments`, `language`, `text` | transcription worker | Flattened `TranscriptionResult`. |
| `workbook_id` | PlexiSum | Link to a workbook record. |

Path and access safety are centralized in `src/core/artifacts/storage/`:

- `safe_storage_key(key)` ([`paths.py`](../../src/core/artifacts/storage/paths.py)) lexical-normalizes a relative key (backslashes to `/`, drops `.`, rejects absolute/drive/traversal/control characters) for keys persisted before a filesystem lookup.
- `safe_storage_path(base, *parts)` resolves a candidate and proves it is contained under the resolved base, defeating `..` segments and symlinks.
- `authorize_artifact_access(...)` ([`access.py`](../../src/core/artifacts/storage/access.py)) fails closed unless the fetched artifact is bound to the requested ID *and* the caller-supplied authorizer grants `artifact.view`; it is used by the export route to close IDORs.

Deleting an artifact cascades `artifact_ops`, linked `voice_calls`, the PlexiSum workbook (when applicable), and best-effort soft-deletion of media referenced by the payload.

### Suite workspace bounds

Suite workspaces (PlexiSum workbooks and PlexiStash items) share the constants and validators in [`src/core/suite/boundaries.py`](../../src/core/suite/boundaries.py): `MAX_WORKSPACE_TITLE_LENGTH = 500`, `MAX_WORKSPACE_DESCRIPTION_LENGTH = 2000`, tag length 80 and count 100, `MAX_WORKSPACE_PAYLOAD_BYTES = 50 MiB`, formula length 8192 and nesting depth 128, CSV import 2 MB, XLSX import 20 MiB, and a 1,000,000-cell import ceiling. Free-form cell strings (100,000 chars) and JSON metadata (16,000 serialized chars, depth 12, 200 container items, 4,000-char strings) are bounded before persistence. App IDs are matched against `SUITE_APP_IDS` (`plexichat`, `plexiscribe`, `plexiscript`, `plexiboard`, `plexistash`, `plexisum`) and the `^[a-z][a-z0-9_]{2,31}$` pattern; suite artifact types are `plexiscribe`, `plexiscript`, `whiteboard`, `stash`, `sum`; suite capabilities are `plexiscribe`, `plexiscript`, `artifacts_whiteboard`, `plexistash`, `plexisum`. Artifact IDs must be positive Snowflakes. See the [Suite overview](../suite/README.md).

## Core manager

`ArtifactManager(BaseManager)` in `src/core/artifacts/manager.py` wraps the repository and the `artifacts` config. Public methods:

| Method | Behavior |
| --- | --- |
| `create(...)` | Allocates a Snowflake ID, resolves retention, computes `expires_at`, persists the row, and emits a lifecycle event. |
| `get(id)` / `count(filters)` | Fetch one artifact or count matching rows. |
| `update(id, expected_rev=None, **fields)` | Updates known fields; with `expected_rev` it is an atomic conditional update that bumps `rev`, returning `None` when stale. Recomputes `expires_at` when `retention_policy` changes. |
| `delete(id, purge_media=True, ...)` | Removes the row and cascades ops, calls, and media; emits an event and an audit entry. |
| `list_with_filters(filters, ...)` | Merges conversation/server/channel/author scope into filters and lists rows. |
| `list_ops(id, after_seq, limit)` | Replays the ordered `artifact_ops` log. |
| `set_server_retention_days` / `get_server_retention_days` | Manage the per-server override and refresh inherited `expires_at` values. |
| `get_feature_settings` / `set_feature_setting` / `set_feature_settings_bulk` | Manage per-server feature overrides. |
| `convert_upload_to_artifact(...)` | Creates an `UPLOAD`/`FILE` artifact from an existing attachment without re-uploading media. |

Repository sort keys are restricted to an allow-list (`created_at`, `title`, `type`, `duration`), `list_artifacts` defaults to 200 items when no limit is supplied, and `search` uses an escaped `LIKE` over title and summary.

**Upload conversion.** `convert_upload_to_artifact` requires the attachment dict to contain `attachment_id` or `id`; it copies `filename`, `content_type`, `size`, `url`, and (when a dict) `metadata` into `payload`. `size` is coerced with `int()`: numeric strings are accepted, unparseable or negative values raise `ValueError` (surfaced by the route as `400`, never a 500). Sizes above `max_artifact_size_mb` are rejected. The route additionally verifies the source message's author and scope and validates the authoritative media size from `media_files` when a `file_id` is present in attachment metadata.

## Voice calls and transcription

`VoiceCallManager` in [`src/core/artifacts/voice_calls.py`](../../src/core/artifacts/voice_calls.py) mediates between `voice_calls` and the linked `voice_call` artifact. The voice module wraps these calls so an artifacts failure never breaks voice.

| Method | Behavior |
| --- | --- |
| `start_call(channel_id, server_id, initiator_id, conversation_id=None)` | Inserts a `voice_calls` row (`started_at` now, `participant_count` 1) and, when the `artifacts` capability is `available`, a linked `LIVE` `voice_call` artifact whose `payload` records `voice_call_id`, `channel_id`, `participant_count`, and the initial `participant_ids` roster. |
| `end_call(call_id, participant_ids=None)` | Sets `ended_at`, `duration_seconds`, and `participant_count`, merges the final roster, and moves the artifact to `COMPLETED`. |
| `mark_recorded(call_id, recorded)` | Mirrors the flag on both rows; clamped to `false` when recording is disabled. |
| `add_consent` / `remove_consent` / `revoke_consent_everywhere` | Atomically update the deduplicated `consented_participants` JSON list. Recording starts only when the current participant roster is a subset of the consented set. |
| `set_transcript(call_id, transcript_artifact_id)` | Links the transcript and sets `has_transcript = true` on the source artifact. |
| `get_active_by_channel(channel_id)` | Returns the active call for a channel, if any. |

**Transcription.** The framework in [`src/core/artifacts/transcription/README.md`](../../src/core/artifacts/transcription/README.md) turns a finished, recorded call into a `TRANSCRIPT` artifact. `get_transcription_provider()` selects `LocalWhisperProvider`, `OpenAIWhisperProvider`, or `AzureSpeechProvider`; all return a `TranscriptionResult` with timestamped, optionally speaker-attributed segments and flattened text. `transcribe_call(call_id, db, config)` loads the call, enforces gating, resolves `recording_ref` from the linked artifact's payload, runs the provider, creates the transcript artifact, links it with `set_transcript`, and emits `ARTIFACT_UPDATE`. `schedule_transcribe_call` is the fire-and-forget entry point called from the voice lifecycle hook when a call ends.

Transcription runs only when `enabled` and `auto_transcribe` are true, the `voice_transcription` capability is exactly `available`, the call was recorded, and consent is satisfied. Consent is **unanimous**: when `consent_required` is true (the default), every distinct participant in the persisted roster must have consented (roster ⊆ `consented_participants`), falling back to a count comparison only when no roster exists. The worker also applies the `max_audio_minutes` soft cap. See [Voice API](../api/voice.md) and [voice configuration](../deployment/configuration/config-voice.md).

## Retention

Retention resolves in this priority (both in `ArtifactManager._resolve_retention_days` for new rows and `retention.resolve_retention_days` for the scheduled sweep):

1. An explicit per-artifact `retention_policy` carrying `days`.
2. A per-server override: the `server_artifact_settings.retention_days` row when `allow_per_server_override` is true (also `artifacts.servers.<server_id>.retention_days` in config for the manager path). A row with `retention_days = NULL` means never expire for that server.
3. The global `default_retention_days` (`null` = never expire).
4. The evaluation TTL when evaluation mode is active without the master license.

Day counts are bounded to 1..36500. `compute_expires_at()` returns `None` for `None` or non-positive days and otherwise `created_at + days * 86400 * 1000` (milliseconds).

`RetentionCleanupJob` is a daemon thread started at boot when `artifacts.retention.run_cleanup_interval_minutes > 0` (stored in `modules_store["artifact_retention"]`). Each `run_once()` cycle:

1. Applies retention windows: sets `expires_at` for artifacts that have a `retention_policy` but no expiry.
2. Runs PlexiStash ticket cleanup and purges deleted Suite items after `suite_deleted_retention_days`.
3. Calls `purge_expired()` unless `purge_expired` is `false` (then only windows are applied).

`purge_expired()` deletes rows with `expires_at <= now`, cascades their media, and writes a tamper-evident `artifact.retention_purge` audit entry. Admins can trigger it on demand with `POST /api/v1/admin/artifacts/retention/purge`.

## Capabilities

The capability service ([`src/core/artifacts/capabilities.py`](../../src/core/artifacts/capabilities.py)) resolves each feature to a single `CapabilityState`:

| State | Meaning |
| --- | --- |
| `available` | Usable. |
| `evaluation` | Usable via the license-free fallback; content is auto-expiring. |
| `disabled_by_config` | Turned off in config. |
| `disabled_by_license` | Required license feature is missing (and evaluation is off). |
| `dependency_missing` | A runtime dependency (for example Whisper) is not installed. |
| `misconfigured` | Enabled and licensed but required configuration (for example an API key) is missing or the provider is unknown. |

Evaluated features: `artifacts`, `artifacts_whiteboard`, `plexiboard` (alias of `artifacts_whiteboard`), `plexiscribe`, `plexiscript`, `plexistash`, `plexisum`, `voice_transcription`, and `voice_recording`. `plexiboard` returns the same verdict as `artifacts_whiteboard` so the two keys cannot disagree. `is_usable()` treats both `available` and `evaluation` as usable; gates that require a fully licensed state check for `available` explicitly. `get_capability()` / `get_artifact_capabilities()` are cache-backed and fail closed; `clear_capability_cache()` invalidates them after a license/config change.

### Endpoints

| Method | Path | Access | Response |
| --- | --- | --- | --- |
| `GET` | `/api/v1/capabilities/artifacts` | Authenticated user | `{feature: {feature, state, message, details}}`. Optional `feature` and `state` filters; `details` are scrubbed to launcher-safe scalars. |
| `GET` | `/api/v1/admin/capabilities` | Host-restricted admin with `config.read` | `{capabilities: {...}, summary: {total, available_count, unavailable_count, available, unavailable, by_state}}` with raw details. |

The admin panel calls the second endpoint and renders one banner per feature. See [Gateway intents](../websocket/intents.md) for the related client intents.

## REST API

All user routes sit under `/api/v1/artifacts` and require a valid auth token. Bot tokens are rejected for create/update/delete/convert: the user identity must be the author. Scoped checks use server RBAC for server-scoped artifacts and conversation membership/ownership for DMs and groups. The inline message emitted on create/convert is a `MESSAGE_CREATE` with `message_type = "artifact"` and `metadata.artifact_id` referencing the artifact.

### User endpoints

| Method | Path | Permission | Purpose |
| --- | --- | --- | --- |
| `POST` | `/artifacts` | `artifact.create` | Create an artifact and emit the inline transcript message. |
| `GET` | `/artifacts` | `artifact.view` | List with `conversation_id`, `channel_id`, `server_id`, `author_id`, `artifact_type` (comma-separated), `status`, `recorded`, `has_transcript`, `search`, `sort_by`, `sort_order`, `limit` (1..200), `offset`, `include_payload`. Disabled artifact types are filtered out. |
| `GET` | `/artifacts/{artifact_id}` | `artifact.view` | Fetch one artifact (full payload); `404` when missing. |
| `PATCH` | `/artifacts/{artifact_id}` | `artifact.edit` or author | Update mutable fields; optional top-level `rev` for optimistic concurrency (`409` when stale). Payloads are merged and capped at 1 MB. |
| `DELETE` | `/artifacts/{artifact_id}` | `artifact.delete` or author | Delete the artifact and its cascade. |
| `POST` | `/artifacts/convert-upload` | `artifact.create` | Convert an existing `msg_attachments` row into an artifact; `404` if attachment or message is missing. |
| `GET` | `/artifacts/{artifact_id}/export` | `artifact.view` | Stream a downloadable file. `export_format`: `html` (default), `md`, `txt`, `pdf`, `odt`, or native `plexiscribe` / `plexiscript` / `plexiboard`. Rate-limited per user. |
| `GET` | `/artifacts/{artifact_id}/ops` | `artifact.view` | Replay persisted ops with `after_seq` and `limit` (1..2000). |

Permission names resolved through the scope layer are `artifact.view`, `artifact.create`, `artifact.edit`, and `artifact.delete`. `artifact.manage_retention` exists in the server permission vocabulary but the retention endpoints are admin-guarded instead.

### Admin endpoints

Under `/api/v1/admin/artifacts` by default (the admin path is configurable via `admin_ui.path`). Every route is host-restricted and requires `admin.artifacts.manage`; force-delete additionally requires an approved `artifacts.force_delete` request bound to the exact artifact.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/artifacts` | Page across every server (`limit`, `offset`, optional `before` keyset cursor); returns `{total, items}`. |
| `DELETE` | `/artifacts/{artifact_id}` | Force-delete any artifact; returns `{success, id}`. |
| `POST` | `/artifacts/retention/purge` | Purge expired artifacts; returns `{purged: <count>}`. |
| `POST` | `/artifacts/retention/server` | Set or clear a per-server override with `{server_id, retention_days}`; `null` clears it. |
| `GET` | `/artifacts/features/{feature}` | Read per-server feature overrides (`?server_id=`). Allowed features: `plexiscribe`, `plexiscript`, `plexiboard`, `whiteboard`, `voice`. |
| `POST` | `/artifacts/features/{feature}` | Write per-server overrides with `{server_id, settings}`; `null` clears a setting. |

## Real-time fabric

Collaborative artifacts sync through the WebSocket gateway. REST remains the source of truth for persisted state; the fabric relays in-memory deltas and snapshots.

### Gateway opcodes

Defined in `GatewayOpcode` ([`src/api/websocket/opcodes.py`](../../src/api/websocket/opcodes.py)):

| Opcode | Name | Direction | Purpose |
| --- | --- | --- | --- |
| 60 | `ARTIFACT_SUBSCRIBE` | client → server | Subscribe to an artifact's live updates. |
| 61 | `ARTIFACT_UNSUBSCRIBE` | client → server | Unsubscribe. |
| 62 | `ARTIFACT_OP` | client → server → clients | Relay a delta to subscribers. |
| 63 | `ARTIFACT_SYNC` | server → client | Full snapshot for a late joiner. |
| 68 | `ARTIFACT_OP_REJECTED` | server → client | A stale `edit` op (numeric `rev` below the committed revision) was dropped; re-fetch and re-base. |

PlexiSum workbooks use opcodes 64–67 (`SUM_SUBSCRIBE`, `SUM_UNSUBSCRIBE`, `SUM_OP`, `SUM_SYNC`). See [Gateway opcodes](../websocket/opcodes.md).

### Events and intents

`EventType` in `src/core/events/types.py` defines `ARTIFACT_CREATE`, `ARTIFACT_UPDATE`, `ARTIFACT_DELETE`, and `ARTIFACT_OP`. `GatewayIntent.ARTIFACTS = 1 << 20` gates their delivery and is in both `default_intents()` and `all_intents()`; workbook events use `GatewayIntent.SUMS = 1 << 21`.

### Relay helpers

`src/api/websocket/artifacts.py` owns the subscription registry and four helpers:

- `relay_artifact_op(dispatcher, artifact_id, op, actor_id, ...)` — revalidates artifact/capability/access per viewer, fans an `ARTIFACT_OP` to subscribers (carrying `seq` and stringified Snowflakes), then calls the federation bridge. Persistence is the handler's job, not the relay's.
- `send_artifact_ack(connection, artifact_id, op, seq)` — echoes a persisted op back to its actor as an acknowledgement.
- `send_artifact_sync(connection, artifact_id, snapshot)` — sends a full snapshot to a late joiner.
- `send_artifact_op_rejected(connection, artifact_id, op, current_rev)` — tells an actor its stale edit was dropped.

Inbound federated relays pass `forward_to_federation=False` so an op cannot ping-pong between two instances.

## Federation (PlexiJoin)

`FederationArtifactBridge` in [`src/core/artifacts/federation.py`](../../src/core/artifacts/federation.py) connects the local artifact fabric to PlexiJoin. It is built at boot only when PlexiJoin is licensed, its encryption service is available, and a database exists, then attached with `set_artifact_federation_bridge()` and stored in `modules_store["artifact_federation"]`.

- **Connection resolution.** `plexijoin_connections` is instance-scoped with no per-server column, so ops and events are forwarded to *every active federation link*, regardless of the artifact's local server. The artifact's `server_id` is still resolved and required before anything is forwarded; artifacts with no server are skipped.
- **Operation forwarding.** `relay_artifact_op` calls `bridge.forward_artifact_op(artifact_id, op, actor_id)` after local fan-out; errors are caught so federation never breaks local relay.
- **Event forwarding.** `forward_artifact_event(event_type, artifact)` shares create/update/delete events.
- **Transport.** The shipped default is `HttpFederationTransport`: payloads are signed with HMAC-SHA256 over the body plus `x-plexijoin-timestamp` and `x-plexijoin-nonce` headers, POSTed to `/api/v1/federation/artifact-op` or `/api/v1/federation/artifact-event` with pinned, SSRF-validated targets and retry/backoff. A log-only fallback transport is used when no PlexiJoin manager is available. `set_federation_transport(fn)` replaces it.
- **Accounting and visibility.** Each forward records outbound traffic through `PlexiJoinManager.record_traffic`; `get_federated_artifact_visibility(server_id)` returns whether at least one active link exists.

The inbound handlers in [`src/api/routes/federation.py`](../../src/api/routes/federation.py) authenticate the HMAC signature (not a user token) and bound the payload. The bridge only forwards: it never grants remote participants local permissions, and federated artifact visibility stays gated by the local route and permission layer. See [deployment licensing](../deployment/licensing.md).

## DSAR and privacy

Artifacts, voice calls, and transcripts are personal data.

**Export.** `VoiceCollector` in `src/core/dsar/collectors/voice.py` contributes the `voice` category with `voice_states`, `voice_calls` (initiated or consented), `voice_call_artifacts` (authored voice calls), and `transcripts` (authored transcript artifacts with inline `transcript_text` extracted from `payload`). DSAR preview counts expose `content_artifacts`, `content_transcripts`, and `voice_voice_calls`. JSON and ZIP exports serialize the collected data.

**Erasure.** `anonymize_user_artifacts(db, user_id, config)` in `src/core/artifacts/privacy.py`, called from `AccountReaper.purge_user`, follows the shared `anonymize_content` policy:

- `anonymize_content = true` (default): rows are kept but `author_id` becomes the anonymized sentinel, titles are replaced with `[deleted user content]`, inline transcript/document text is stripped from `payload`, the user is removed from `consented_participants`, and their `artifact_ops` rows are deleted. Calls they initiated are anonymized, not removed.
- `anonymize_content = false`: artifacts authored by the user, their media, and calls they initiated are deleted; consented entries are removed from other calls.
- In both modes, artifact content shared with a server is scrubbed rather than deleted, because other members co-own it. The function returns the number of rows touched.

## Admin panel

The server-rendered dashboard has an **Artifacts** tab (`data-tab="artifacts"`) backed by `src/api/templates/admin/dashboard/23-account.js`:

- `renderArtifactCapabilities()` reads `/api/v1/admin/capabilities` and renders banners for `artifacts`, `plexiscribe`, `plexiscript`, `plexiboard`, `voice_transcription`, and `voice_recording` with the state label, message, and details.
- `renderArtifactList()` reads `/api/v1/admin/artifacts` and renders a table with a **Force delete** button per row (confirmed, then `DELETE`), plus a refresh action.
- A per-server feature-override form posts to `/api/v1/admin/artifacts/features/{feature}` for Plexiscribe, Plexiscript, and Plexiboard defaults.
- `runRetentionPurge()` posts to `/api/v1/admin/artifacts/retention/purge` and reports the `{purged}` count; `saveServerRetention()` posts `{server_id, retention_days}` to `/api/v1/admin/artifacts/retention/server`, where a blank value clears the override.

## CLI and operations

There is no artifact-specific CLI subcommand. Artifact tables are created by the normal migration run: `python main.py migrate-db` (or `--dry-run` to validate) applies pending migrations, including `000_initial_schema` and `002_artifact_rev`. Runtime management is through configuration, the REST endpoints above, and the admin panel. See the [CLI overview](../cli/overview.md) and [migrations reference](../migrations.md).

## Runnable examples

Set `BASE` and `TOKEN` first. Snowflake IDs are sent and returned as decimal strings.

```bash
BASE=https://localhost:8443/api/v1
TOKEN='<your-bearer-token>'
AUTH="Authorization: Bearer $TOKEN"
JSON='Content-Type: application/json'
```

Create an artifact in a conversation:

```bash
curl -sS -X POST "$BASE/artifacts" -H "$AUTH" -H "$JSON" \
  -d '{"conversation_id":"123456789","artifact_type":"upload","title":"Design doc","payload":{"filename":"design.pdf"}}'
```

List only voice-call artifacts with payloads omitted:

```bash
curl -sS -G "$BASE/artifacts" -H "$AUTH" \
  --data-urlencode 'artifact_type=voice_call' \
  --data-urlencode 'include_payload=false' \
  --data-urlencode 'limit=50' --data-urlencode 'sort_order=desc'
```

Patch with optimistic concurrency (`rev`), then export and replay ops:

```bash
curl -sS -X PATCH "$BASE/artifacts/123456789" -H "$AUTH" -H "$JSON" \
  -d '{"rev":4,"title":"Renamed doc"}'

curl -sS "$BASE/artifacts/123456789/export?export_format=md" -H "$AUTH" -o artifact.md

curl -sS "$BASE/artifacts/123456789/ops?after_seq=0&limit=500" -H "$AUTH"
```

Check capabilities and trigger an admin purge:

```bash
curl -sS "$BASE/capabilities/artifacts" -H "$AUTH"
curl -sS "$BASE/admin/capabilities" -H "$AUTH" \
  -H 'X-Admin-Token: <admin-token>'

curl -sS -X POST "$BASE/admin/artifacts/retention/purge" -H "$AUTH" \
  -H 'X-Admin-Token: <admin-token>'
```

Python (core manager, no HTTP):

```python
from src.core.artifacts.manager import ArtifactManager
from src.core.artifacts.models import ArtifactType

manager = ArtifactManager(db, config=None)
artifact = manager.create(
    conversation_id=123,
    author_id=456,
    artifact_type=ArtifactType.UPLOAD,
    title="Design doc",
)
fetched = manager.get(artifact.id)
page = manager.list_with_filters({"artifact_type": "voice_call"}, server_id=1)
manager.delete(artifact.id)
```

## Related documentation

- [Default configuration reference](../default-config.md) — full config template.
- [Feature overview](../features.md) — all Plexichat features.
- [Voice API](../api/voice.md) and [voice configuration](../deployment/configuration/config-voice.md).
- [Permissions](../end-user/permissions.md) and [admin RBAC](../admin/rbac.md).
- [Suite overview](../suite/README.md) — workbooks and vaults.
- [Gateway opcodes](../websocket/opcodes.md) and [Gateway intents](../websocket/intents.md).
- [Artifacts module reference](../../src/core/artifacts/README.md) and [transcription reference](../../src/core/artifacts/transcription/README.md).
