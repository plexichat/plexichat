# Events, artifacts, and related hardening — batch findings

This is a maintenance record of a batch of correctness and hardening fixes
across the event bus, WebSocket gateway, artifact transcription pipeline,
reports, automod, avatars, voice signaling, DM creation, and the HTTP body-size
middleware. Each entry records the observable failure mode, the change that
addresses it, and the committed source that is authoritative for the behaviour.

Read this as an index into the code, not as a substitute for it. Where a value
or a branch matters, the source path and symbol are named so the claim can be
checked directly.

## How to verify

The regression suite for this batch lives at
[`src/tests/features/test_events_artifacts_batch.py`](../src/tests/features/test_events_artifacts_batch.py)
and contains 19 tests. Run it from the repository root:

```bash
python -m pytest src/tests/features/test_events_artifacts_batch.py -q
```

Individual areas can be exercised by node id, for example:

```bash
python -m pytest \
  src/tests/features/test_events_artifacts_batch.py \
  -q -k 'events or websocket or artifacts'
```

## Events layer

### Idle-TTL eviction no longer touches critical subscribers

**Failure mode:** the idle sweep could remove a critical subscriber's
`_last_used` entry while leaving the callback registered. Cap eviction selects
by the oldest `_last_used` timestamp, so the two views of the pool drifted and
later eviction decisions were wrong. Evictions were also logged at `DEBUG`,
invisible at default log levels.

**Change:** `_maybe_prune_locked` in `src/core/events/manager.py` now filters
candidates with `cb not in self._critical_subscribers`, leaving critical
entries — and their bookkeeping — intact. Evictions increment
`_evicted_subscribers` and log at `WARNING`. The counter is exposed through
`get_loss_metrics()` as `evicted_subscribers`, alongside `subscribers` and
`critical_subscribers`.

### Cross-worker echo guard ignores pre-identity events

**Failure mode:** events published before a worker calls `set_worker_id` are
tagged `sw="unknown"`. A consumer that drops any frame whose source tag equals
its own ID also dropped siblings' `unknown` frames on multi-worker deployments.

**Change:** the consumer in `src/api/websocket/__init__.py` skips a message
only when the source tag is non-empty, is not `"unknown"`, and equals the local
worker ID. Pre-identity frames are therefore delivered rather than discarded.

### Emission failures are visible

**Failure mode:** `gateway_emit._emit` in `src/core/events/gateway_emit.py`
logged dispatch failures at `DEBUG`, so serialization or routing errors were
silent at normal log levels.

**Change:** the failure path now logs at `WARNING` and still returns `None`
without raising, preserving the non-fatal delivery contract.

### Replay-buffer overflow is observable

**Failure mode:** `Session.add_replay_event` in
`src/api/websocket/session.py` evicted the oldest frame without any signal, so
a RESUME could silently return an incomplete event window.

**Change:** the first eviction per session sets `_replay_overflow_warned` and
logs a `WARNING` naming the event-count and byte-budget ceilings. The buffer
itself is bounded by `max_replay_events` and `MAX_SESSION_REPLAY_BYTES`, and
restored frames are re-checked against the current intent mask by
`_replay_event_allowed`. See [the WebSocket gateway](websocket/README.md).

### Close handshake is serialized with sends

**Failure mode:** `Connection.close` could interleave a final frame from a
racing `send_json` after the close handshake.

**Change:** `close()` in `src/api/websocket/connection.py` now acquires
`_send_lock` around the WebSocket close, using the same lock as the send path.

### Compressed sends reset on failure

**Failure mode:** a partially failed compressed send left the shared
`zlib.compressobj()` mid-stream, corrupting every later binary frame on that
connection.

**Change:** `send_json` in `src/api/websocket/connection.py` rebuilds the
context after a failed send so the next frame starts at a clean boundary.

### Dispatcher loop lookup no longer drops events

**Failure mode:** the fallback used `asyncio.get_event_loop()` (deprecated and
error-prone outside a running loop) and silently dropped events when no loop
was available.

**Change:** the dispatcher in `src/api/websocket/dispatcher.py` prefers
`asyncio.get_running_loop()`, falls back to the captured per-connection loop
(`self._loop` / `GatewayDispatcher._serving_loop`), and logs a `WARNING` when
an event cannot be dispatched.

### Voice speaking channel IDs are validated

**Failure mode:** `handle_voice_speaking` compared an authoritative integer
`voice_state.channel_id` with a raw client-supplied string, so valid speaking
updates never dispatched.

**Change:** `src/api/websocket/handlers/voice.py` now parses inbound IDs
through `_parse_channel_id` / `parse_snowflake` before any comparison, and
rejects malformed IDs with close code `DECODE_ERROR`. See [the voice API](api/voice.md).

### Health reports real event metrics

**Failure mode:** `src/api/routes/health.py` read `events_module.event_manager`,
but the module only defined `_manager`, so advisory fields were always `None`.

**Change:** `src/core/events/__init__.py` exposes a PEP 562 `__getattr__`
alias for `event_manager`, letting `/health` surface genuine loss metrics.
The health fields remain advisory: `status` and `version` are the contract.

## Artifacts and transcription

### The fallback queue is bounded and thread-safe

**Failure mode:** the scheduling queue was an unbounded `asyncio.Queue`
created outside a running loop and written from arbitrary threads.

**Change:** `src/core/artifacts/transcription/worker.py` now uses one shared
`queue.Queue(maxsize=_QUEUE_MAX)` with `_QUEUE_MAX = 512`. The async drainer
polls it; `queue.Full` drops the job with a `WARNING` instead of growing
memory. See [artifacts](features/artifacts.md).

### Segmented recordings are transcribed

**Failure mode:** `_resolve_local_recording_path` rejected
`call_<id>_track_<n>.*` files, so consent-interrupted calls were never
transcribed.

**Change:** the resolver in
`src/core/artifacts/transcription/worker.py` accepts both the single-file
`call_<id>.*` form and the per-track form.

### The audio duration cap is enforced

**Failure mode:** `max_audio_minutes` was documented but never applied.

**Change:** the worker reads `transcription.max_audio_minutes` and skips a job
with a `WARNING` when the recorded duration exceeds the configured cap.

### Diarizer discovery failures are memoized

**Failure mode:** a failed `_find_diarization_module()` or import was retried
on every job — for example, probing `pyannote` without a Hugging Face token.

**Change:** `src/core/artifacts/transcription/provider.py` records
`_diarization_failed` so later jobs continue with `unknown` speakers instead
of repeating the failing probe.

### Attachment sizes are coerced at the boundary

**Failure mode:** `convert_upload_to_artifact` compared a possibly-string
`size` against the byte cap, raising `TypeError` and surfacing as HTTP 500.

**Change:** `src/core/artifacts/manager.py` coerces the declared size with
`int()`; unparseable or negative values raise `ValueError("invalid size")`,
which the route maps to `400`, and over-cap values raise a size-limit
`ValueError`. It does not silently treat a bad size as zero.

### Listing is bounded in the repository

**Failure mode:** an omitted `limit` returned the entire `artifacts` table;
only the HTTP route clamped the value.

**Change:** `list_artifacts` in `src/core/artifacts/repository.py` applies
`_DEFAULT_LIST_LIMIT = 200` so internal callers are bounded too.

### Voice-call updates cannot rewrite identity columns

**Failure mode:** `update_voice_call` allowed callers to overwrite `id`,
`artifact_id`, `created_at`, and `updated_at`.

**Change:** `src/core/artifacts/repository.py` skips
`_VOICE_CALL_IMMUTABLE_COLUMNS` unconditionally; a call with only immutable
fields is a no-op that returns the existing row. See [artifacts](features/artifacts.md).

## Reports

### Missing timestamps default to zero

**Failure mode:** short tuple rows in `src/core/reports/__init__.py` fell back
to index 11 or 8 — the priority column — producing invalid `reported_at`
values.

**Change:** row-to-model conversion now uses `row.get("reported_at", 0)`, so a
missing timestamp is `0` rather than a neighbouring column's value.

### Reopening clears stale review metadata

**Failure mode:** setting a report back to `open` left `resolved_at`,
`resolved_by`, `reviewed_at`, and `reviewed_by` from a previous review, so the
report still displayed as reviewed.

**Change:** `src/api/routes/features/reports.py` detects
`body.status == "open"` and clears those lifecycle fields (and escalation
metadata) in the status-update path. See [the reports API](api/reports.md).

## Automod

### Rate tracking is an UPDATE-first upsert

**Failure mode:** `_increment_rate_tracking` in
`src/core/automod/manager/tracking.py` used SELECT-then-UPDATE/INSERT.
Concurrent violations collided on the `UNIQUE` constraint, and the fail-open
fast check let the violating message through.

**Change:** the counter issues a conditional `UPDATE` first, then inserts only
on a miss and re-applies an `UPDATE` when the insert loses a race. Every
violation is counted exactly once.

## Avatars

### Checksum caches are bounded

**Failure mode:** `_avatar_checksum_cache` and `_icon_checksum_cache` were
plain dictionaries with no cap.

**Change:** `src/api/routes/avatars/storage.py` uses `_BoundedChecksumCache`
with `_MAX_CHECKSUM_CACHE_ENTRIES = 4096`; all writes go through
`_cache_set_checksum`, which evicts the oldest entry at the cap (and handles
the legacy plain-dict path). The same bound applies to the negative-lookup
and initials caches.

### Uploads invalidate the route-local checksum

**Failure mode:** `upload_avatar` invalidated Valkey but not the route-local
checksum dict, so clients kept receiving `304` for an old avatar.

**Change:** `src/api/routes/users/avatar.py` calls
`_invalidate_user_avatar_cache(current_user.user_id)` after a successful
upload.

## Voice

### Quality hints are validated and channel-bound

**Failure mode:** `update_quality_hint` accepted arbitrary floats — negative,
huge, `NaN`, or infinity — and stored them verbatim, poisoning the shared
`BandwidthEstimator`. It also allowed a member of one channel to write metrics
for a peer bound to another channel.

**Change:** `src/core/voice/signaling/manager/quality_mixin.py` now:

- checks the hint's channel against the peer's signaling connection and
  returns `False` on a mismatch;
- coerces numeric metrics with `float()` and drops non-finite values;
- clamps `packet_loss` to `[0, 100]`, `jitter` to `[0, 10000]`, and other
  metrics to non-negative ranges before storing them.

## Messaging

### Concurrent DM creation is idempotent

**Failure mode:** two users creating the same DM at once both missed the
lookup; the loser's `create_dm_lookup` insert hit `UNIQUE(user1, user2)` and
surfaced as HTTP 500.

**Change:** `src/core/messaging/services/conversation.py` re-queries the
lookup on insert failure and returns the winner's conversation, caching it
when Valkey is available; the original error is re-raised only if no existing
row is found.

## Middleware

### Malformed Content-Length returns 400

**Failure mode:** `int(content_length)` on a non-numeric header raised
`ValueError` and surfaced as HTTP 500.

**Change:** `MaxBodySizeMiddleware` in `src/api/app.py` treats an unparseable
header as an error and returns `400 Invalid Content-Length`; a numeric length
above the effective cap still returns `413 Request body too large`. Actual
bytes consumed are also bounded by the wrapped `receive()` callable, so a
missing or chunked length cannot bypass the cap. See
[the performance notes](performance.md) and [security overview](security.md).

## See also

- [Getting started](getting-started.md)
- [Security overview](security.md)
- [Performance](performance.md)
- [WebSocket gateway](websocket/README.md)
- [Voice API](api/voice.md)
- [Reports API](api/reports.md)
- [Artifacts](features/artifacts.md)
