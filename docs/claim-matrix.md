# Runtime claim → source → test matrix

This document maps externally visible runtime and security claims to the
authoritative committed source that defines them and to the regression test
that prevents silent drift. It is a maintenance reference, not a marketing
page: every value below is a shipped default or a literal constant that can be
read directly from the code, and every path is mounted by the application
itself rather than inferred from prose.

Use it when you need to answer "what does the server actually do by default?"
or when you are about to change one of these behaviours. Each claim, its
source, and its test are checked together by a parity suite, so they must move
together in a single change.

## Scope and conventions

- **Claim** — the externally observable behaviour. HTTP methods are included,
  and paths are written as a client sees them (including the configured API
  prefix).
- **Authoritative source** — the file (and, where useful, the symbol) that is
  the single source of truth. Paths are relative to the repository root.
- **Regression guard** — a test function in
  `src/tests/security/test_claim_parity.py`, named exactly as committed.

All numeric values are *shipped defaults*. They are overridable through the
configuration described in [configuration.md](configuration.md); the matrix
records what the server does when nothing is overridden. Licensed or
product-gated behaviour is layered above these runtime defaults and does not
change the constants recorded here.

## Matrix

| Claim | Authoritative source | Regression guard |
| --- | --- | --- |
| The WebSocket gateway is `GET(ws) /gateway` at the **root**, not under `/api/v1`. | `src/api/websocket/gateway.py` — `@router.websocket("/gateway")` on `gateway_endpoint`; `src/api/app.py` includes `gateway_router` with no prefix, while `api_router` is mounted with `prefix=config.api_prefix` (default `/api/v1`, `src/api/config.py`). See [websocket/connection.md](websocket/connection.md). | `test_gateway_websocket_path_is_root_gateway_not_api_v1` |
| Readiness is `GET /api/v1/ready` (minimal `{"status":"ready"}`, no-store) and detailed health is `GET /api/v1/health`. | `src/api/routes/health.py` — `@router.get("/ready")` and `@router.get("/health")`; the router is included in `api_router` and mounted at `config.api_prefix` in `src/api/app.py`. See [api/system.md](api/system.md). | `test_health_router_defines_health_and_ready_under_api_prefix_mount` |
| Root `GET /health` proxies the canonical handler; it is not a second implementation. | `src/api/app.py` — `health_redirect()` awaits `src.api.routes.health.health_check`, carries its headers, and sets `Cache-Control: no-store`. | `test_root_health_path_proxies_to_api_health_handler` |
| PKCE uses `S256` only: a `code_challenge` is required and any other method is rejected. | `src/api/routes/auth/oauth.py` — `oauth_login_init` rejects a `code_challenge_method` other than `None` or `"S256"`, requires a RFC 7636 `code_challenge`, and forwards `code_challenge_method="S256"` to the provider; `src/core/auth/oauth/pkce.py` derives challenges with `hashlib.sha256(...)` and defaults `code_challenge_method="S256"`. See [oauth-scopes.md](oauth-scopes.md). | `test_oauth_state_cookie_name_and_pkce_constants`, `test_oauth_login_enforces_s256_and_requires_challenge` |
| The OAuth state cookie is `plexichat_oauth_state`: `HttpOnly`, `SameSite=Lax`, `Secure` when session cookies are secure, scoped to `Path={api_prefix}/auth/oauth`. | `src/api/routes/auth/oauth.py` — `OAUTH_STATE_COOKIE` and `_oauth_cookie_params()`; `_clear_oauth_state_cookie()` mirrors the same attributes so deletion succeeds. | `test_oauth_state_cookie_name_and_pkce_constants` |
| OAuth login accepts no client verifier: a non-empty `code_verifier` is rejected with `400`, and the verifier is required only at the callback. | `src/api/routes/auth/oauth.py` — `oauth_login_init` declares an optional `code_verifier` parameter solely to reject it (the server never mints or forwards a verifier at login), while the callback handler requires `code_verifier` and verifies it against the stored challenge. | `test_oauth_login_rejects_code_verifier_when_provided` |
| Channel ratchet updates use opcode `50` / event name `RATCHET_UPDATE` and are server-push only. | `src/api/websocket/opcodes.py` — `GatewayOpcode.RATCHET_UPDATE = 50` (an `IntEnum`); `src/core/events/types.py` — `RATCHET_UPDATE = "RATCHET_UPDATE"`; `src/api/websocket/dispatcher.py` broadcasts frames with `op: 50`, `t: "RATCHET_UPDATE"`. | `test_ratchet_opcode_and_event_name_constants` |
| A ratchet interval rotates after `1000` messages **or** `86400` seconds (both overridable); the wire format is `ENC:3:`. | `src/utils/encryption/channel_ratchet/manager.py` — `DEFAULT_MAX_MESSAGES_PER_INTERVAL = 1000`, `DEFAULT_MAX_INTERVAL_AGE_SECONDS = 86400`, config keys `ratchet_max_messages` / `ratchet_max_age_seconds`, and `ENC:3:{interval_id}:...` framing. See [features.md](features.md). | `test_ratchet_rotation_defaults_1000_msgs_or_86400s` |
| DSAR export endpoints live under `/api/v1/users/@me/data-export*`: `POST` and `GET` on the collection, `GET` and `DELETE` on `/{request_id}`, and `GET` on `/{request_id}/download`. | `src/api/routes/users/composer.py` registers the five routes; `src/api/routes/__init__.py` mounts the users router at `/users`, and `src/api/app.py` mounts `api_router` at `config.api_prefix`. See [api/users.md](api/users.md). | `test_dsar_data_export_routes_and_rate_limit` |
| Creating a data export is limited to `1` request per `24h` (`86400` seconds) per user. | `src/api/routes/users/dsar.py` — `@custom_rate_limit(config=RateLimitConfig(requests=1, window_seconds=86400))` on `request_data_export`. | `test_dsar_data_export_routes_and_rate_limit` |
| Shipped rate-limit defaults (all overridable): global `25000/60s` with burst `5000`; user `10000/60s` with burst `2500`, hourly `300000`, daily `5000000`; IP `5000/60s` with burst `1500`, hourly `150000`, daily `1000000`. | `src/core/ratelimit/config.py` — `_build_global_limit()`, `_build_user_limit()`, `_build_ip_limit()` with `rate_limiting.*` fallbacks; `src/config_defaults.py` — the `rate_limiting` block. See [rate-limits.md](rate-limits.md). | `test_ratelimit_global_user_ip_defaults` |

## Keeping the matrix honest

- When a claim changes intentionally, update the source of truth, this row, and
  the parity test in the **same** change. A row without a passing test is a
  documentation bug.
- Prefer symbols and mounted paths over copied literals: a constant referenced
  by name survives refactors; a number copied into prose does not.
- Licensed and product-gated features (the channel ratchet is one) are recorded
  here by their runtime constants; the licence gate is enforced above this
  layer.
- [security.md](security.md) and [admin-hardening.md](admin-hardening.md)
  describe the broader security posture. This matrix only records claims that
  have a machine-checkable source and test.

## Verification

Run the parity suite from the repository root:

```bash
python -m pytest src/tests/security/test_claim_parity.py -q
```

With the API running at its shipped default (`127.0.0.1:8000`, from
`src/config_defaults.py`), the health claims can be checked directly:

```bash
BASE_URL="${BASE_URL:-http://127.0.0.1:8000}"
curl -fsS "$BASE_URL/api/v1/ready"                 # {"status":"ready"}
curl -fsS "$BASE_URL/api/v1/health"                # detailed health JSON
curl -sS -D - "$BASE_URL/health" -o /dev/null      # same handler, no-store
```

The opcode and ratchet constants can be inspected without starting the server:

```bash
python - <<'PY'
from src.api.websocket.opcodes import GatewayOpcode
from src.utils.encryption.channel_ratchet.manager import (
    DEFAULT_MAX_MESSAGES_PER_INTERVAL,
    DEFAULT_MAX_INTERVAL_AGE_SECONDS,
)

print(GatewayOpcode.RATCHET_UPDATE.value)  # 50
print(DEFAULT_MAX_MESSAGES_PER_INTERVAL)   # 1000
print(DEFAULT_MAX_INTERVAL_AGE_SECONDS)    # 86400
PY
```
