# Features, flags, and capabilities

Plexichat has two related but distinct feature systems. Keep them separate when
reading configuration or API output:

1. **User features** (`src/core/features`) — per-user tier, badges, and feature
   flags that administrators grant. Stored in the database and exposed through
   the user and admin feature routes.
2. **Capability states** (`src/core/artifacts/capabilities.py`) — a computed
   availability verdict for each artifacts/Suite feature, derived from server
   configuration, the license, and installed runtime dependencies. Exposed to
   clients and admins through the capability routes.

This page describes both, the configuration that drives them, and the admin
routes that manage them. For the full endpoint contract see the
[Features API](api/features.md) and the [Admin API](api/admin.md).

## User features (`src/core/features`)

### Initialization

The module must be initialized with a database handle before any other call:

```python
from src.core import features

features.setup(db)          # once at startup
features.is_setup()         # -> bool
```

Calling a feature function before `setup()` raises `RuntimeError`.

### Configuration

All settings live under `user_features` in `config.yaml` and are read at call
time (not cached as a frozen object). The shipped defaults in
`src/config_defaults.py` are:

| Key | Default | Meaning |
| --- | --- | --- |
| `alpha_registration_enabled` | `true` | Grant the `alpha` tier and `alpha_tester` badge to every new registration. |
| `default_tier` | `standard` | Tier used when a user has no row or their grant expired. |
| `badge_display_limit` | `5` | Maximum badges returned by `get_user_badges()`. |
| `available_badges` | eight names | Allow-list validated by `add_badge()`. |
| `rate_limit_tiers` | see below | Named tiers mapped to their limits. |

The eight default badges are `alpha_tester`, `early_supporter`, `staff`,
`verified`, `bug_hunter`, `contributor`, `moderator`, and `partner`. Display
metadata (name, display name, description, emoji icon, hex color) is defined by
`Badge` in `src/core/features/models.py` and served by the admin badge route.

Default tier limits from `src/config_defaults.py`:

| Tier | Multiplier | Voice min/day | Video min/day | Uploads/day | File MB | Storage MB | Servers | Message length | Reactions | Pins | Emoji slots |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `standard` | 1.0 | 120 | 60 | 50 | 50 | 5120 | 100 | 2000 | 20 | 50 | 50 |
| `alpha` | 2.0 | 480 | 240 | 200 | 25 | 10240 | 200 | 4000 | 50 | 100 | 100 |
| `premium` | 3.0 | -1 | -1 | 500 | 100 | 51200 | 500 | 4000 | 100 | 200 | 250 |
| `staff` | 10.0 | -1 | -1 | -1 | 500 | -1 | -1 | 8000 | -1 | -1 | -1 |

`-1` means **unlimited**. Operator configuration may use it only on the fields
listed in `TIER_UNLIMITED_FIELDS` (`src/core/features/validation.py`); other
callers reject negative limits. Every configured value is bounded by
`validate_tier_limits()` before it is used.

Two fallback details matter when diagnosing limits:

- `get_available_tiers()` returns the configured tier names; if the config has
  no `rate_limit_tiers` it falls back to `standard`, `alpha`, `premium`. The
  shipped config also defines `staff`.
- `DEFAULT_TIER_LIMITS` in `models.py` is the built-in fallback for tiers absent
  from config. It defines only `standard`, `alpha`, and `premium`, and uses a
  10 MB file limit for `standard` — the shipped config overrides that with
  50 MB. An unknown tier raises `InvalidTierError`; a known built-in tier falls
  back to its built-in limits.

Example configuration block:

```yaml
user_features:
  alpha_registration_enabled: false
  default_tier: standard
  badge_display_limit: 5
  available_badges:
    - alpha_tester
    - early_supporter
    - staff
    - verified
    - bug_hunter
    - contributor
    - moderator
    - partner
  rate_limit_tiers:
    standard:
      multiplier: 1.0
      max_voice_minutes_per_day: 120
      max_video_minutes_per_day: 60
      max_file_uploads_per_day: 50
      max_file_size_mb: 50
      max_storage_mb: 5120
      max_servers: 100
      max_message_length: 2000
      max_reactions_per_message: 20
      max_pins_per_channel: 50
      custom_emoji_slots: 50
```

### Reading flags, tiers, and badges

```python
from src.core import features  # already set up via features.setup(db)

user_id = 123456789012345678
tier = features.get_user_tier(user_id)                # current or default tier
limits = features.get_tier_limits(tier)               # limits for a tier name
user_limits = features.get_user_tier_limits(user_id)  # convenience wrapper
multiplier = features.get_rate_limit_multiplier(user_id)
badges = features.get_user_badges(user_id)            # capped by badge_display_limit
record = features.get_user_features(user_id)          # full record, or None

if features.has_feature(user_id, "some_bool_flag"):
    ...
```

Behavior grounded in `src/core/features/__init__.py`:

- `get_user_features()` returns a detached copy (mutating it cannot poison later
  reads), backed by a 5-second LRU. Rows with an `expires_at` are never cached.
- `get_user_tier()` returns `get_default_tier()` when there is no row or when
  `expires_at` is in the past (compared in Unix milliseconds).
- `get_rate_limit_multiplier()` returns the tier's `multiplier` (for example
  `1.0` for `standard`, `2.0` for `alpha`). See [Rate limits](rate-limits.md).
- `get_user_badges()` returns at most `badge_display_limit` badges; the bound is
  clamped by `bounded_int()` on every read.

**What a feature flag actually is.** `has_feature(user_id, key)` validates the
key against the grammar `^[a-z][a-z0-9_]{0,63}$` (rejecting dunder/reserved
names), checks expiry, then returns `getattr(record, key, False) is True`. Only
a literal boolean `True` grants a flag. The `UserFeatures` model currently
persists `rate_limit_tier`, `badges`, `granted_by`, `granted_at`, `expires_at`,
and `notes`; it defines no boolean flag attributes. Consequently keys such as
`can_voice` resolve to `False` today — do not treat `has_feature()` as a voice
or badge gate. Badges are strings, so `"alpha_tester"` is not a flag either.
Validation helpers in `src/core/features/validation.py` also provide
`validate_feature_flags()` (at most 100 entries) and `feature_enabled_for()`,
a deterministic percentage rollout (`user_id % 10000` vs. the percentage, with
an optional force-included target list capped at 1000). `has_feature()` does not
call the rollout helper.

### Alpha registration mode

When `alpha_registration_enabled` is `true`, `apply_new_user_features(user_id)`
is called after registration and inserts a `user_features` row with
`rate_limit_tier = "alpha"` and `badges = ["alpha_tester"]`. The grant is
permanent for those users; turning the flag off affects only future
registrations. When the flag is off the function returns `None`.

```python
from src.core import features

if features.is_alpha_registration_enabled():
    features.apply_new_user_features(user_id)  # normally called by registration
```

### Expiration

`expires_at` is a Unix timestamp in **milliseconds** (`null`/absent means
permanent). When it is in the past:

- `get_user_tier()` returns the default tier.
- `has_feature()` returns `False`.
- Badges keep their stored values; expiration does not remove them.

Grant-owning rows are excluded from the feature cache so these checks stay
authoritative rather than serving a stale cached verdict.

### Admin writes

All write helpers take an `admin_id` for the audit fields. The core module does
not enforce authorization; the admin routes do (see below).

```python
from src.core import features

# Create or update a user's tier and grant metadata.
features.set_user_features(
    user_id=123,
    admin_id=1,
    rate_limit_tier="premium",
    expires_at=1735689600000,
    notes="30-day premium trial",
)

features.set_user_tier(123, 1, "alpha")            # tier only
features.add_badge(123, 1, "alpha_tester")        # validated against available_badges
features.remove_badge(123, 1, "alpha_tester")
```

- `set_user_features()` validates the tier against `get_available_tiers()`,
  raises `InvalidTierError` for unknown tiers, and writes `granted_by`/`granted_at`.
- `add_badge()` raises `InvalidBadgeError` for a badge outside
  `available_badges`; both badge helpers invalidate the cached row and the
  `user_profile:{user_id}` Valkey entry when Valkey is available.
- Every mutation invalidates the user's feature-cache entry.

### Storage

`src/core/features/schema.py` creates three tables (idempotently, via
`CREATE TABLE IF NOT EXISTS`):

| Table | Purpose |
| --- | --- |
| `user_features` | One row per user: `rate_limit_tier`, JSON `badges`, `granted_by`, `granted_at`, `expires_at`, `notes`. |
| `user_feature_usage` | Per-day usage counters for limits (unique on `user_id`, `usage_type`, `usage_date`). |
| `user_features_audit` | Append-only record of admin changes (`admin_id`, `action`, old/new values). |

The tables are separate from `auth_users` so feature queries and audit history
do not touch account rows.

## Capability states (`src/core/artifacts/capabilities.py`)

### States

Every evaluated feature resolves to exactly one `CapabilityState`:

| State | Meaning |
| --- | --- |
| `available` | The feature is usable. |
| `evaluation` | License-free trial; usable, and content is auto-cleared after `evaluation.ttl_days`. |
| `disabled_by_config` | Disabled by a `false` config flag. |
| `disabled_by_license` | Required license feature is absent and evaluation mode is off. |
| `dependency_missing` | A runtime dependency is missing (for example Whisper is not installed). |
| `misconfigured` | Enabled and licensed but provider/credentials are invalid, or evaluation failed (fail-closed). |

`CapabilityInfo` carries `feature`, `state`, `message`, and `details`.
`is_usable(state)` returns `True` only for `available` and `evaluation`; feature
gates should use `capability_allows_artifact()` / `is_usable()` so the
evaluation path behaves like a licensed deployment. Unknown features and any
evaluation error resolve to `misconfigured` — the service never raises.

### Evaluated features

`get_artifact_capabilities(config=None)` returns a dict keyed by feature. The
gates implemented in `capabilities.py` are:

| Feature | Config gate | License / dependency gate |
| --- | --- | --- |
| `artifacts` | `artifacts.enabled = false` → `disabled_by_config` | none; otherwise `available` |
| `artifacts_whiteboard` | `artifacts.enabled` or `artifacts.whiteboard.enabled` false → `disabled_by_config` | missing license → evaluation or `disabled_by_license` |
| `plexiboard` | alias of `artifacts_whiteboard` (same state) | same verdict as the whiteboard |
| `plexiscribe` | `artifacts.enabled` or `artifacts.plexiscribe.enabled` false → `disabled_by_config` | missing license → evaluation or `disabled_by_license` |
| `plexiscript` | `artifacts.enabled` or `artifacts.plexiscript.enabled` false → `disabled_by_config` | missing license → evaluation or `disabled_by_license` |
| `plexistash`, `plexisum` | `artifacts.enabled` or the feature's own `enabled` false → `disabled_by_config` | missing license → evaluation or `disabled_by_license` |
| `voice_transcription` | `artifacts.enabled` or `artifacts.voice.transcription.enabled` false → `disabled_by_config` | unlicensed → `disabled_by_license` (no evaluation fallback); licensed → provider check |
| `voice_recording` | `artifacts.enabled` or `artifacts.voice.allow_recording` false → `disabled_by_config` | none; otherwise `available` |

Provider checks for `voice_transcription`:

- `local_whisper` → `dependency_missing` when the provider is not importable,
  otherwise `available`.
- `openai` / `azure` → `misconfigured` when the API key is empty, otherwise
  `available`.
- An unknown provider, or a provider factory `ValueError`, → `misconfigured`.

With shipped defaults, `artifacts.voice.transcription.enabled` is `false`, so
`voice_transcription` is `disabled_by_config` until explicitly enabled and
licensed; `voice_recording` is `available` by default.

### Evaluation mode

`artifacts.evaluation.enabled` (default `false`) lets a deployment try a
licensed Suite feature without a license: an unlicensed, config-enabled feature
resolves to `evaluation` instead of `disabled_by_license`, with
`ttl_days` (default 30, minimum 1) controlling ephemeral content cleanup via
`evaluation_ttl_days()`. Deployments holding the master `artifacts` license
keep their normal retention policy. See [Licensing](deployment/licensing.md).

### Caching and invalidation

Verdicts for calls without an explicit `config` are memoized in a bounded LRU
(5-second TTL, 256 entries, 256 KiB) with concurrent cold misses coalesced per
feature. Passing an explicit `config` bypasses the cache and always evaluates
fresh. After a license hot-swap or config reload, call `clear_capability_cache()`
so no cached `available` verdict can outlive a revoked entitlement. The two
HTTP payload caches (launcher and admin) are separate 5-second caches with
warm-up helpers and their own `clear_*` functions.

### License feature keys

`ARTIFACTS_LICENSE_FEATURES` in `src/config_defaults.py` declares the keys
checked through `utils.licensing.has_feature(name, default=False)`:

`artifacts`, `artifacts_whiteboard`, `voice_transcription`, `plexiscribe`,
`plexiscript`, `plexistash`, `plexisum`.

These keys are fixed in code; the `licensed_feature` strings in the
`artifacts` config block are documentation of the same names. A license lookup
that fails returns `False`, so capability checks fail closed.

### Capability API

| Endpoint | Access | Response |
| --- | --- | --- |
| `GET /api/v1/capabilities/artifacts` | Authenticated user | `{feature: {feature, state, message, details}}` |
| `GET /api/v1/admin/capabilities` | Admin + host restriction + `config.read` | Same map plus a top-level `summary` |

The user route accepts optional `feature` (max 128 characters) and `state`
(one of the enum values) query filters, scrubs `details` to launcher-safe
scalars via `scrub_details()`, and bounds output to 100 features, 1000-character
messages, and 20 detail keys of 512 characters each. Invalid enum values are
rejected before the handler runs; internal failures return a generic `500`
envelope. The admin route intentionally returns *raw* details (such as the
transcription provider) and adds:

```json
{
  "summary": {
    "total": 9,
    "available_count": 2,
    "unavailable_count": 7,
    "available": ["..."],
    "unavailable": ["..."],
    "by_state": {
      "available": ["..."],
      "evaluation": [],
      "disabled_by_config": ["..."],
      "disabled_by_license": [],
      "dependency_missing": [],
      "misconfigured": []
    }
  }
}
```

Both routes run their security/host gates before consulting the 5-second
payload cache. See the [Admin API](api/admin.md) and
[API configuration](deployment/configuration/config-api.md).

## Admin feature routes

Route registration lives in `src/api/routes/__init__.py`: the admin router is
mounted at `admin_ui.path` (default `/admin`), the user-feature router is
mounted without an extra prefix, and the feature-expansion router is mounted at
`/features`. All paths below are relative to the configured API prefix
(`/api/v1` by default).

| Method | Path | Required scope | Purpose |
| --- | --- | --- | --- |
| `GET` | `/users/@me/features` | user token | Own badges (with display info), tier, and tier limits. |
| `GET` | `/admin/users/{user_id}/features` | admin + `users.read` | Another user's `rate_limit_tier`, badges, tier limits, `expires_at`. |
| `PUT` | `/admin/users/{user_id}/features` | admin + `users.tier` | Update tier and/or `expires_at`/`notes`. |
| `GET` | `/admin/tiers` | admin + `config.read` | Tier catalog and the default tier name. |
| `GET` | `/admin/badges` | admin + `config.read` | Available badge catalog with display info. |
| `GET` | `/admin/capabilities` | admin + `config.read` + host restriction | Raw capability map plus summary. |

Key access rules implemented in
`src/api/routes/features/tier_features.py` and
`src/api/routes/admin/capabilities.py`:

- `get_admin_access()` accepts a user token carrying `administrator`, `admin.*`,
  or `*` **or** a dedicated admin session token, and enforces the host-level
  perimeter (`check_host_restriction(request, require_admin_ui=False)`).
- Admin membership alone is **not** enough for scoped reads/writes. Each
  endpoint additionally calls `check_admin_permission(user_id, scope, db)` for
  `users.read`, `users.tier`, or `config.read`, and fails closed when the
  permission subsystem is unavailable. A scoped admin without the scope gets
  `403`.
- `GET /users/@me/features` returns the field `tier`; the admin endpoint
  returns `rate_limit_tier` for the same value.

The `PUT` request body (`UpdateFeaturesRequest`) has three optional fields:
`rate_limit_tier`, `expires_at` (milliseconds), and `notes`. Typical calls:

```bash
TOKEN="..."        # normal user token
ADMIN_TOKEN="..."  # admin session / scoped admin token
BASE="http://localhost:8000/api/v1"

# Own features
curl -sS -H "Authorization: Bearer $TOKEN" "$BASE/users/@me/features"

# Capability catalogs
curl -sS -H "Authorization: Bearer $TOKEN" "$BASE/capabilities/artifacts?state=disabled_by_license"
curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" "$BASE/admin/capabilities"

# Admin user features
curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" \
  "$BASE/admin/users/123456789012345678/features"
curl -sS -X PUT -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"rate_limit_tier":"premium","notes":"trial"}' \
  "$BASE/admin/users/123456789012345678/features"

# Catalogs
curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" "$BASE/admin/tiers"
curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" "$BASE/admin/badges"
```

Admin endpoints are host-restricted; from a non-loopback development host you
must be inside the configured `admin_ui.host_restriction.allowed_hosts`.

## Related documentation

- [Features API](api/features.md) — full request/response contract.
- [Admin API](api/admin.md) — admin route reference.
- [API reference](api/index.md) — endpoint index.
- [Default configuration reference](default-config.md) — all configuration keys.
- [Configuration overview](configuration.md) — how configuration is loaded.
- [Licensing](deployment/licensing.md) — license tiers and feature keys.
- [Artifacts](features/artifacts.md) — artifact types, retention, and capability consumers.
- [Static client](features/static-client.md) — the launcher that reads capability notices.
- [Feature-route hardening](feature-route-hardening.md) — ID parsing and error envelopes.
- [Admin overview](admin/index.md) · [Admin RBAC](admin/rbac.md) — admin scopes and roles.
- [Rate limits](rate-limits.md) · [Security best practices](security.md) · [Getting started](getting-started.md).
