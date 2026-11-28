# Artifacts

Artifacts are durable, first-class records attached to Plexichat conversations. They cover voice calls and their recordings and transcripts, uploaded files, collaborative whiteboards, PlexiScribe documents, PlexiScript code files, PlexiStash vault items, and PlexiSum workbooks. Every artifact is a row in the `artifacts` table with a Snowflake ID, an owning scope (`conversation_id`, `channel_id`, `server_id`), an author, a type, a status, and a JSON `payload` holding type-specific data.

The code is split by responsibility:

| Area | Source |
| --- | --- |
| Schema, models, repository, manager | [`src/core/artifacts/`](../../src/core/artifacts/README.md) |
| HTTP routes | `src/api/routes/artifacts/` and `src/api/routes/admin/artifacts.py` |
| Real-time relay | `src/api/websocket/artifacts.py` |
| Voice lifecycle hooks | `src/core/artifacts/voice_calls.py` |
| Defaults | [`src/config_defaults_artifacts.py`](../../src/config_defaults_artifacts.py) |

> The defaults below come from `get_artifacts_defaults(data_dir)` in [`src/config_defaults_artifacts.py`](../../src/config_defaults_artifacts.py), which is what the server loads. The generated example in the [default configuration reference](../default-config.md) can differ; where it does, the code is authoritative.

## Contents

- [Licensing and evaluation mode](#licensing-and-evaluation-mode)
- [Configuration](#configuration)
- [Data model](#data-model)
- [Manager and repository](#manager-and-repository)
- [Voice calls and transcription](#voice-calls-and-transcription)
- [Retention](#retention)
- [Capabilities](#capabilities)
- [REST API](#rest-api)
- [Real-time fabric](#real-time-fabric)
- [Federation](#federation)
- [Privacy and DSAR](#privacy-and-dsar)
- [Admin panel](#admin-panel)
- [CLI and operations](#cli-and-operations)
- [Runnable examples](#runnable-examples)
- [Related documentation](#related-documentation)

## Licensing and evaluation mode

Artifact features are gated by license features checked with `utils.licensing.has_feature(name, default=False)`:

| Feature | Gates |
| --- | --- |
| `artifacts` | Master switch for the whole subsystem. |
| `artifacts_whiteboard` | Live whiteboard artifacts. |
| `voice_transcription` | Automatic transcription of recorded calls. |
| `plexiscribe` | Collaborative document editor. |
| `plexiscript` | Collaborative code editor. |
| `plexistash` | PlexiStash vault. |
| `plexisum` | PlexiSum workbooks. |

`voice_recording` is a **capability**, not a license feature; it is controlled by `artifacts.voice.allow_recording`.

With `artifacts.evaluation.enabled: true`, a licensed Suite feature that has no matching license can be used in the `evaluation` capability state rather than being refused. Content created that way is ephemeral: `evaluation_ttl_days()` supplies the retention window (`ttl_days`, default 30) when the master `artifacts` license is absent. Some gates are stricter — voice-call artifact creation and the transcription worker require `available`, not `evaluation`. See [Capabilities](#capabilities).

## Configuration

All settings live under the top-level `artifacts` key. This block matches the code defaults (long allow-lists abbreviated):

```yaml
artifacts:
  enabled: true
  default_retention_days: null          # null = never expire
  evaluation:
    enabled: false
    ttl_days: 30
  allow_per_server_override: true
  max_artifact_size_mb: 200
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
    allowed_languages: [python, javascript, typescript, json, markdown, go, rust,
      sql, yaml, html, css, cpp, c, java, ruby, php, bash, lua, swift, kotlin,
      scala, r, dart, graphql, dockerfile, makefile, toml, ini, protobuf, xml, csv, conf]
    blocked_extensions: [.exe, .dll, .dmg, .pkg, .bin, .wasm, .so, .o, .a,
      .class, .jar, .pyc, .pyo, .elf]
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
      output_dir: <data-dir>/recordings   # platform data base, not the checkout
      max_duration_minutes: 120
      format: webm
    transcription:
      provider: local_whisper
      enabled: false                      # off until explicitly enabled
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
    run_cleanup_interval_minutes: 60      # 0 disables the job
    purge_expired: true
    suite_deleted_retention_days: 30
```

### Top-level keys

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Master switch. |
| `default_retention_days` | `null` | Global lifetime; `null` means no automatic expiry. |
| `evaluation` | `enabled: false`, `ttl_days: 30` | License-free fallback and its auto-delete window. |
| `allow_per_server_override` | `true` | Permit a per-server retention row to override the global value. |
| `max_artifact_size_mb` | `200` | Cap applied when an upload is converted into an artifact. |

### Suite apps

`plexiscribe`, `plexiscript`, `plexistash`, and `plexisum` each expose `enabled` and `licensed_feature`. The document and code editors additionally expose size and participant limits; PlexiScript declares `allowed_languages`, `allowed_extensions`, and a `blocked_extensions` deny-list. The whiteboard block exposes `enabled`, `licensed_feature`, `max_participants`, `persist_ops`, `op_rate_per_sec`, and `native_format_version`. Suite work apps share the bounds validators in `src/core/suite/boundaries.py`; see the [Suite overview](../suite/README.md).

### Voice and transcription

`voice.allow_recording` gates recording: `mark_recorded(call_id, True)` is clamped to `false` when it is off. Transcription is disabled until `voice.transcription.enabled` is explicitly `true`. `provider` selects `local_whisper`, `openai`, or `azure`; an empty API key makes the provider `misconfigured`, and a missing Whisper install makes it `dependency_missing`. `max_audio_minutes` (default 120) is a soft cap: the worker skips a longer call. The config loader expands `${VAR}` and `${VAR:-default}` placeholders, so the OpenAI and Azure keys can come from the environment. See the [transcription module reference](../../src/core/artifacts/transcription/README.md).

## Data model

### Tables

`create_tables()` in [`schema.py`](../../src/core/artifacts/schema.py) uses `CREATE TABLE IF NOT EXISTS`, so creation is idempotent. A migration calls it; the `rev` column is added by `002_artifact_rev.py`.

| Table | Key columns |
| --- | --- |
| `artifacts` | `id` (Snowflake INTEGER PK), `conversation_id`, `channel_id`, `server_id`, `author_id`, `artifact_type`, `title`, `summary`, `status` (default `completed`), `recorded`, `has_transcript`, `payload` (JSON TEXT), `retention_policy`, `expires_at` (ms; `NULL` = never), `license_feature`, `rev` (default `0`), `created_at`, `updated_at`. Indexes include `conversation_id`, `server_id`, `author_id`, `artifact_type`, `created_at`, composite `(created_at, id)`, `expires_at`, `(conversation_id, created_at)`, and `(author_id, created_at)`. |
| `voice_calls` | `id`, `artifact_id`, `conversation_id`, `channel_id`, `server_id`, `initiator_id`, `started_at`, `ended_at`, `duration_seconds`, `recorded`, `transcript_artifact_id`, `consented_participants` (JSON list), `participant_count`, timestamps. Indexed on `artifact_id`, `conversation_id`, `server_id`. |
| `artifact_ops` | Append-only op log: `id` (auto-increment), `artifact_id`, `seq`, `op_type`, `actor_id`, `data` (JSON TEXT), `created_at`; `UNIQUE(artifact_id, seq)` plus indexes on `artifact_id` and `(artifact_id, seq)`. |
| `server_artifact_settings` | `server_id` (`UNIQUE`), `retention_days`, timestamps — the per-server retention override. |
| `server_artifact_feature_settings` | `server_id`, `feature`, `setting_key`, `setting_value`, timestamps; `UNIQUE(server_id, feature, setting_key)`. |

All IDs are Snowflake integers except the local auto-increment ids in `artifact_ops` and the two settings tables. Ordering within an artifact is by `seq`.

### Types and statuses

[`models.py`](../../src/core/artifacts/models.py) defines `ArtifactType` with nine members: `voice_call`, `whiteboard`, `upload`, `file`, `transcript`, `future`, `plexiscribe`, `plexiscript`, and `sum`. A missing persisted type maps to `FUTURE`; an unknown **string** raises `ValueError`, so schema drift is visible instead of being silently relabelled. `ArtifactStatus` has `live`, `completed`, and `archived`. Boolean columns are `0`/`1` in the database and `bool` on the model; `payload` is a `dict` and `consented_participants` a `list[int]`.

### Revisions

Editor writes carry a monotonic `rev`. It used to live in `payload["rev"]`; it now lives in the dedicated `artifacts.rev` column and is enforced atomically with `UPDATE ... WHERE rev = ?` (migration `002`). A `PATCH` with a stale top-level `rev` returns `409`. The legacy payload guard in [`revision.py`](../../src/core/artifacts/revision.py) rejects a write whose payload `rev` is less than **or equal to** the persisted value — equal revisions from a racing tab are stale too — but only when both payloads carry a numeric `rev`.

### Payload keys

`payload` is JSON TEXT. These keys are the stable storage contract per type:

| Key | Written by | Meaning |
| --- | --- | --- |
| `voice_call_id`, `channel_id`, `participant_count`, `participant_ids` | `VoiceCallManager` | Call identity and the distinct roster used for unanimous consent. |
| `duration_seconds` | `end_call` | Final duration, merged into the artifact payload. |
| `recording_ref`, `recording_file_id`, `recording_file_ids`, `recording_urls` | `RecordingManager` | Where the audio lives; resolved by the transcription worker. |
| `attachment_id`, `filename`, `content_type`, `size`, `url`, `metadata` | `convert_upload_to_artifact` | Copied from a `msg_attachments` row. |
| `segments`, `language`, `text` | transcription worker | Flattened transcription result. |
| `workbook_id` | PlexiSum | Link to a workbook record. |

### Storage safety

- `safe_storage_key(key)` in [`storage/paths.py`](../../src/core/artifacts/storage/paths.py) lexical-normalizes a relative key: backslashes become `/`, `.` segments are dropped, and absolute paths, drive prefixes, `..` traversal, and control characters are rejected. Use it for keys persisted before any filesystem lookup.
- `safe_storage_path(base, *parts)` resolves the candidate after joining, follows symlinks, and proves the result is contained under the resolved base; otherwise it raises `UnsafeStoragePath`.
- `authorize_artifact_access(...)` in [`storage/access.py`](../../src/core/artifacts/storage/access.py) fails closed unless the fetched artifact is bound to the requested ID **and** a caller-supplied authorizer grants `artifact.view`. The export route uses it to close IDORs.

Deleting an artifact cascades `artifact_ops`, linked `voice_calls`, the PlexiSum workbook when applicable, and a best-effort soft-delete of media referenced by the payload.

## Manager and repository

`ArtifactManager(BaseManager)` in [`manager.py`](../../src/core/artifacts/manager.py) wraps the repository and the `artifacts` config:

| Method | Behaviour |
| --- | --- |
| `create(...)` | Allocates a Snowflake ID, resolves retention, computes `expires_at`, persists the row, and emits a lifecycle event. |
| `get(id)` / `count(filters)` | Fetch one artifact or count matching rows. |
| `update(id, expected_rev=None, **fields)` | Updates known fields; with `expected_rev` it is an atomic conditional update that bumps `rev`, returning `None` when stale. |
| `delete(id, purge_media=True, ...)` | Deletes the row and cascades ops, calls, and media; writes an audit entry. |
| `list_with_filters(filters, ...)` | Merges conversation/channel/server/author scope into filters and lists rows. |
| `append_op` / `list_ops(id, after_seq, limit)` | Append to and replay the ordered `artifact_ops` log. |
| `set_server_retention_days` / `get_server_retention_days` | Manage the per-server override. |
| `get_feature_settings` / `set_feature_setting` / `set_feature_settings_bulk` | Manage per-server feature overrides. |
| `convert_upload_to_artifact(...)` | Creates an `UPLOAD`/`FILE` artifact from an existing attachment without re-uploading media. |

The repository restricts sort keys to an allow-list (`created_at`, `title`, `type`, `duration`), defaults `list_artifacts` to 200 items, and implements `search` with an escaped `LIKE` over title and summary.

**Upload conversion** requires an `attachment_id` or `id` in the attachment dict. `filename`, `content_type`, `size`, `url`, and `metadata` are copied into `payload`; `size` is coerced with `int()` (numeric strings accepted, garbage or negatives rejected), and values above `max_artifact_size_mb` are refused. The route also verifies the source message's author and scope and validates the authoritative media size from `media_files` when a `file_id` is present.

## Voice calls and transcription

`VoiceCallManager` in [`voice_calls.py`](../../src/core/artifacts/voice_calls.py) mediates between `voice_calls` and the linked `voice_call` artifact. The voice module wraps these calls so an artifacts failure never breaks voice.

| Method | Behaviour |
| --- | --- |
| `start_call(channel_id, server_id, initiator_id, conversation_id=None)` | Inserts a `voice_calls` row (`started_at` now, `participant_count` 1) and, when the `artifacts` capability is `available`, a linked `LIVE` artifact whose payload records the call ID, channel, and initial roster. |
| `end_call(call_id, participant_ids=None)` | Sets `ended_at`, `duration_seconds`, and the final roster, then moves the artifact to `COMPLETED`. |
| `mark_recorded(call_id, recorded)` | Mirrors the flag on both rows; clamped to `false` when recording is disabled. |
| `add_consent` / `remove_consent` / `revoke_consent_everywhere` | Atomically update the deduplicated `consented_participants` list. Recording starts only when the current roster is a subset of the consented set. |
| `set_transcript(call_id, transcript_artifact_id)` | Links the transcript and sets `has_transcript = true` on the source. |
| `get_active_by_channel(channel_id)` | Returns the active call for a channel, if any. |

`transcribe_call(call_id, db, config)` resolves the recording reference from the linked artifact's payload, runs the selected provider, creates a `TRANSCRIPT` artifact, links it with `set_transcript`, and emits `ARTIFACT_UPDATE`. Transcription runs only when `enabled` and `auto_transcribe` are true, the `voice_transcription` capability is exactly `available`, the call was recorded, and consent is satisfied. Consent is **unanimous** by default: every distinct participant in the persisted roster must have consented (roster ⊆ `consented_participants`), with a count comparison only as a fallback when no roster exists. See the [Voice API](../api/voice.md) and [voice configuration](../deployment/configuration/config-voice.md).

## Retention

Retention resolves in this priority, both for new rows (`ArtifactManager._resolve_retention_days`) and for the scheduled sweep (`resolve_retention_days` in [`retention.py`](../../src/core/artifacts/retention.py)):

1. An explicit per-artifact `retention_policy` carrying `days`.
2. A per-server override (`server_artifact_settings.retention_days`) when `allow_per_server_override` is true. `NULL` means never expire for that server.
3. The global `default_retention_days` (`null` = never expire).
4. The evaluation TTL when evaluation mode is active without the master license.

Day counts are bounded to 1..36500. `compute_expires_at()` returns `None` for `None` or non-positive days, otherwise `created_at + days * 86400 * 1000` (milliseconds).

`RetentionCleanupJob` is a daemon thread started at boot when `run_cleanup_interval_minutes > 0`. Each cycle applies retention windows for artifacts that have a policy but no expiry, runs PlexiStash ticket cleanup, purges deleted Suite items after `suite_deleted_retention_days`, and calls `purge_expired()` unless `purge_expired` is `false`. `purge_expired()` deletes rows whose `expires_at <= now`, cascades their media, and writes a tamper-evident `artifact.retention_purge` audit entry. See [Migrations](../migrations.md) for the schema migrations.

## Capabilities

[`capabilities.py`](../../src/core/artifacts/capabilities.py) resolves each feature to one `CapabilityState`:

| State | Meaning |
| --- | --- |
| `available` | Usable. |
| `evaluation` | Usable via the license-free fallback; content auto-expires. |
| `disabled_by_config` | Turned off in config. |
| `disabled_by_license` | Required license feature is missing. |
| `dependency_missing` | A runtime dependency (for example Whisper) is not installed. |
| `misconfigured` | Enabled and licensed but required config (for example an API key) is missing, or the provider is unknown. |

Evaluated features include `artifacts`, `artifacts_whiteboard`, `plexiboard` (an alias of `artifacts_whiteboard`, so the two cannot disagree), `plexiscribe`, `plexiscript`, `plexistash`, `plexisum`, `voice_transcription`, and `voice_recording`. `is_usable()` accepts both `available` and `evaluation`; gates that need a fully licensed state check for `available` explicitly. Evaluations are cache-backed and fail closed; `clear_capability_cache()` invalidates them after a config or license change.

| Method | Path | Access | Response |
| --- | --- | --- | --- |
| `GET` | `/api/v1/capabilities/artifacts` | Authenticated user | `{feature: {feature, state, message, details}}`; optional filters, launcher-safe details. |
| `GET` | `/api/v1/admin/capabilities` | Host-restricted admin with `config.read` | Raw capability details plus `summary` counts by state. |

## REST API

All user routes sit under `/api/v1/artifacts` and require a valid auth token. Bot tokens are rejected for create/update/delete/convert: the user identity must be the author. Scoped checks use server RBAC for server-scoped artifacts and conversation membership or ownership for DMs and groups. Creating or converting an artifact emits a `MESSAGE_CREATE` with `message_type = "artifact"` and `metadata.artifact_id` pointing at the artifact.

### User endpoints

| Method | Path | Permission | Purpose |
| --- | --- | --- | --- |
| `POST` | `/artifacts` | `artifact.create` | Create an artifact and emit the inline message. |
| `GET` | `/artifacts` | `artifact.view` | List with `conversation_id`, `channel_id`, `server_id`, `author_id`, `artifact_type` (comma-separated), `status`, `recorded`, `has_transcript`, `search`, `sort_by`, `sort_order`, `limit` (1..200), `offset`, `include_payload`. |
| `GET` | `/artifacts/{artifact_id}` | `artifact.view` | Fetch one artifact with full payload; `404` when missing. |
| `PATCH` | `/artifacts/{artifact_id}` | `artifact.edit` or author | Update mutable fields; optional top-level `rev` for optimistic concurrency (`409` when stale). Payloads are merged and capped. |
| `DELETE` | `/artifacts/{artifact_id}` | `artifact.delete` or author | Delete the artifact and its cascade. |
| `POST` | `/artifacts/convert-upload` | `artifact.create` | Convert an existing `msg_attachments` row into an artifact. |
| `GET` | `/artifacts/{artifact_id}/export` | `artifact.view` | Stream a downloadable file. |
| `GET` | `/artifacts/{artifact_id}/ops` | `artifact.view` | Replay persisted ops with `after_seq` and `limit`. |

### Admin endpoints

Under `/api/v1/admin/artifacts` by default (the admin path is configurable via `admin_ui.path`). Every route is host-restricted and requires `admin.artifacts.manage`.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/artifacts` | Page across every server with `limit`, `offset`, and a `before` keyset cursor; returns `{total, items}`. |
| `DELETE` | `/artifacts/{artifact_id}` | Force-delete any artifact. |
| `POST` | `/artifacts/retention/purge` | Purge expired artifacts; returns `{purged: <count>}`. |
| `POST` | `/artifacts/retention/server` | Set or clear a per-server override with `{server_id, retention_days}`; `null` clears it. |
| `GET` | `/artifacts/features/{feature}` | Read per-server feature overrides. Allowed features: `plexiscribe`, `plexiscript`, `plexiboard`, `whiteboard`, `voice`. |
| `POST` | `/artifacts/features/{feature}` | Write per-server overrides with `{server_id, settings}`; `null` clears a setting. |

### Input validation

IDs are ASCII digit strings of at most 64 characters, parsed to a positive value within `SNOWFLAKE_MAX`; anything else returns a `400` with `{"error": {"code": 400, "message": "Invalid <field>"}}`. Unicode decimal digits are explicitly rejected because they create a parser differential. Export formats are limited to `html`, `pdf`, `md`, `odt`, `txt`, `plexiscribe`, `plexiscript`, and `plexiboard`; an unsupported format is a `400`. Download filenames are reduced to ASCII-safe slugs (at most 80 characters plus the format extension). Exports are rate-limited per user (20 per minute) and streamed in 64 KiB chunks.

## Real-time fabric

Collaborative artifacts sync through the WebSocket gateway. REST remains the source of truth for persisted state; the fabric relays in-memory deltas and snapshots.

| Opcode | Name | Purpose |
| --- | --- | --- |
| 60 | `ARTIFACT_SUBSCRIBE` | Subscribe to an artifact's live updates. |
| 61 | `ARTIFACT_UNSUBSCRIBE` | Unsubscribe. |
| 62 | `ARTIFACT_OP` | Relay a delta to subscribers. |
| 63 | `ARTIFACT_SYNC` | Full snapshot for a late joiner. |
| 68 | `ARTIFACT_OP_REJECTED` | A stale `edit` op (numeric `rev` below the committed revision) was dropped. |

PlexiSum workbooks use opcodes 64–67 (`SUM_SUBSCRIBE`, `SUM_UNSUBSCRIBE`, `SUM_OP`, `SUM_SYNC`). See [Gateway opcodes](../websocket/opcodes.md). Event types `ARTIFACT_CREATE`, `ARTIFACT_UPDATE`, `ARTIFACT_DELETE`, and `ARTIFACT_OP` are gated by `GatewayIntent.ARTIFACTS = 1 << 20` (in both `default_intents()` and `all_intents()`); workbook events use `SUMS = 1 << 21`. See [Gateway intents](../websocket/intents.md).

`src/api/websocket/artifacts.py` owns the subscription registry and four helpers: `relay_artifact_op()` revalidates per viewer and fans an `ARTIFACT_OP` out to subscribers; `send_artifact_ack()` echoes a persisted op to its actor; `send_artifact_sync()` sends a snapshot to a late joiner; and `send_artifact_op_rejected()` tells an actor its stale edit was dropped. Persistence is the opcode handler's job, not the relay's. Inbound federated relays pass `forward_to_federation=False` so an op cannot ping-pong between instances.

## Federation

`FederationArtifactBridge` in [`federation.py`](../../src/core/artifacts/federation.py) connects the local fabric to PlexiJoin. It is built at boot only when PlexiJoin is licensed, its encryption service is available, and a database exists. `plexijoin_connections` is instance-scoped, so ops and events are forwarded to every active federation link; a local artifact's `server_id` is still resolved and required, and serverless artifacts are skipped. The default `HttpFederationTransport` signs payloads with HMAC-SHA256 over the body plus timestamp and nonce headers and posts to `/api/v1/federation/artifact-op` or `/api/v1/federation/artifact-event`. Forwarding failures are caught so federation never breaks local relay. The bridge only forwards: it never grants remote participants local permissions. See [deployment licensing](../deployment/licensing.md).

## Privacy and DSAR

Artifacts, voice calls, and transcripts are personal data. The DSAR voice collector contributes voice calls initiated or consented by the user, authored voice-call artifacts, and authored transcripts with inline text extracted from `payload`.

`anonymize_user_artifacts(db, user_id, config)` in [`privacy.py`](../../src/core/artifacts/privacy.py) is called from `AccountReaper.purge_user` and follows the `anonymize_content` policy (default `true`):

- `true`: rows are kept but `author_id` becomes the anonymized sentinel, titles are replaced, inline transcript/document text is stripped from `payload`, the user is removed from `consented_participants`, and their `artifact_ops` rows are deleted. Calls they initiated are anonymized, not removed.
- `false`: artifacts authored by the user, their media, and calls they initiated are deleted; consented entries are removed from other calls.

In both modes, content shared with a server is scrubbed rather than deleted because other members co-own it.

## Admin panel

The server-rendered admin dashboard has an **Artifacts** tab backed by `src/api/templates/admin/dashboard/23-account.js`. It renders capability banners from `/api/v1/admin/capabilities`, lists artifacts with a confirmed **Force delete** action, posts per-server feature overrides to `/api/v1/admin/artifacts/features/{feature}`, and exposes the retention purge and per-server retention forms.

## CLI and operations

There is no artifact-specific CLI subcommand. Artifact tables are created by the normal migration run: `python main.py migrate-db` (or `--dry-run` to validate) applies pending migrations, including `000_initial_schema` and `002_artifact_rev`. Runtime management is through configuration, the REST endpoints, and the admin panel. See the [CLI overview](../cli/overview.md) and [Getting started](../getting-started.md).

## Runnable examples

Set `BASE` and `TOKEN` first. Snowflake IDs are sent and returned as decimal strings.

```bash
BASE=https://localhost:8443/api/v1
TOKEN='<your-bearer-token>'
AUTH="Authorization: Bearer $TOKEN"
JSON='Content-Type: application/json'
```

Create an artifact, then list voice-call artifacts without payloads:

```bash
curl -sS -X POST "$BASE/artifacts" -H "$AUTH" -H "$JSON" \
  -d '{"conversation_id":"123456789","artifact_type":"upload","title":"Design doc","payload":{"filename":"design.pdf"}}'

curl -sS -G "$BASE/artifacts" -H "$AUTH" \
  --data-urlencode 'artifact_type=voice_call' \
  --data-urlencode 'include_payload=false' \
  --data-urlencode 'limit=50' --data-urlencode 'sort_order=desc'
```

Patch with optimistic concurrency, export, and replay ops:

```bash
curl -sS -X PATCH "$BASE/artifacts/123456789" -H "$AUTH" -H "$JSON" \
  -d '{"rev":4,"title":"Renamed doc"}'

curl -sS "$BASE/artifacts/123456789/export?export_format=md" -H "$AUTH" -o artifact.md

curl -sS "$BASE/artifacts/123456789/ops?after_seq=0&limit=500" -H "$AUTH"
```

Check capabilities and trigger an admin purge:

```bash
curl -sS "$BASE/capabilities/artifacts" -H "$AUTH"
curl -sS "$BASE/admin/capabilities" -H "Authorization: Bearer <admin-token>"
curl -sS -X POST "$BASE/admin/artifacts/retention/purge" -H "$AUTH" \
  -H "Authorization: Bearer <admin-token>"
```

Use the core manager directly (no HTTP):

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
