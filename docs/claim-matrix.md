# Claim → source → test matrix

This page is a verification index for externally visible runtime and security
claims. Every row points at the committed source that enforces the claim and at
the parity test that detects drift. Claims are checked by reading constants,
decorators, route registrations and function signatures — not by importing the
running application or scraping prose from elsewhere in the docs.

The committed tree is authoritative. If another document disagrees with a row
here, the source file named in the row wins. When a claim changes, update the
source, the parity test and this page in the same change; never weaken a test to
make it match the prose.

> Scope: server runtime claims only. Operator and client procedures are covered
> in the [Security guide](security.md) and
> [API authentication](api/authentication.md).

## Running the parity checks

From the repository root with the project virtual environment active:

```bash
python -m pytest src/tests/security/test_claim_parity.py -q
```

The suite is pure AST/text analysis: it needs no live server, database or
WebSocket connection. At the time of writing it contains 10 checks, one per
row group below.

To inspect a claim directly against the committed tree without checking out a
branch:

```bash
git show HEAD:src/api/websocket/gateway.py | grep -n 'websocket("/gateway")'
git show HEAD:src/api/routes/auth/oauth.py | grep -n 'OAUTH_STATE_COOKIE\|code_verifier must not'
git show HEAD:src/utils/encryption/channel_ratchet/manager.py | grep -n 'DEFAULT_MAX_MESSAGES_PER_INTERVAL\|WIRE_PREFIX'
git show HEAD:src/core/ratelimit/config.py | grep -n '_build_global_limit\|_build_ip_limit'
```

## Matrix

### HTTP surface and probes

| Claim | Authoritative source | Parity test |
| --- | --- | --- |
| The WebSocket gateway is the root-level `GET(ws) /gateway`, **not** `/api/v1/gateway`. | `src/api/websocket/gateway.py`: `@router.websocket("/gateway")`. `src/api/app.py`: `app.include_router(gateway_router)` with no prefix, while `api_router` is mounted at `config.api_prefix` (default `/api/v1` in `src/api/config.py`). | `src/tests/security/test_claim_parity.py::test_gateway_websocket_path_is_root_gateway_not_api_v1` |
| `GET /api/v1/ready` is a minimal liveness probe: `200` with the body `{"status":"ready"}`, `Cache-Control: no-store`, and no database, Valkey or filesystem checks. | `src/api/routes/health.py`: `@router.get("/ready")`, `_READY_BODY`, `readiness_probe` and its docstring; the router is mounted at `config.api_prefix` by `src/api/app.py`. | `...::test_health_router_defines_health_and_ready_under_api_prefix_mount` |
| `GET /api/v1/health` is the detailed probe; root `GET /health` invokes the same `health_check` handler and returns `Cache-Control: no-store`. | `src/api/routes/health.py`: `@router.get("/health")`, `HealthResponse` (status, version, `events_metrics`, `cross_worker_listener`). `src/api/app.py`: `@app.get("/health")` calling `await health_check(probe_response)`. | `...::test_health_router_defines_health_and_ready_under_api_prefix_mount`, `...::test_root_health_path_proxies_to_api_health_handler` |

The gateway path is used by ordinary clients; see
[WebSocket connection](websocket/connection.md).

### OAuth and PKCE

| Claim | Authoritative source | Parity test |
| --- | --- | --- |
| PKCE uses `S256` only. The challenge is required, must be 43–128 characters matching `^[A-Za-z0-9\-._~]{43,128}$`, and the method is normalised to `S256` on the authorization request; the server hashes the callback verifier with SHA-256. | `src/api/routes/auth/oauth.py`: `_PKCE_CHALLENGE_RE`, `code_challenge_method not in (None, "S256")`, `"code_challenge is required for PKCE OAuth flows"`, `params["code_challenge_method"] = "S256"`. `src/core/auth/oauth/pkce.py`: `code_challenge_method: str = "S256"`, `_create_s256_challenge`. | `...::test_oauth_login_enforces_s256_and_requires_challenge`, `...::test_oauth_state_cookie_name_and_pkce_constants` |
| The OAuth state cookie is named `plexichat_oauth_state` and is issued with `HttpOnly`, `Secure` (per `session_cookie_secure`), `SameSite=Lax` and `Path` set to `{api_prefix}/auth/oauth`. Clearing it mirrors those attributes. | `src/api/routes/auth/oauth.py`: `OAUTH_STATE_COOKIE`, `_oauth_cookie_params`, `_clear_oauth_state_cookie`. | `...::test_oauth_state_cookie_name_and_pkce_constants` |
| The login/init endpoint **rejects a supplied `code_verifier` with 400**. The parameter exists only so misuse fails closed; the verifier is accepted exclusively at the callback, where it is checked against the stored challenge. | `src/api/routes/auth/oauth.py`: `oauth_login_init` signature and the `"code_verifier must not be provided at the OAuth login/init step"` guard; callback-side `verify_pkce` call. | `...::test_oauth_login_rejects_code_verifier_when_provided` |

The last row replaces an older claim that the login signature contained no
`code_verifier` parameter at all. The current implementation keeps the parameter
to return an explicit error; both the source and the test were updated together.
See [OAuth scopes](oauth-scopes.md) for the scope model.

### Channel ratchet

| Claim | Authoritative source | Parity test |
| --- | --- | --- |
| Ratchet updates use gateway opcode `50`, named `RATCHET_UPDATE`. | `src/api/websocket/opcodes.py`: `GatewayOpcode.RATCHET_UPDATE = 50`. | `...::test_ratchet_opcode_and_event_name_constants` |
| Ratchet rotation defaults to **1000 messages or 86400 seconds** per interval; operators can override with `ratchet_max_messages` / `ratchet_max_age_seconds`. Wire payloads use the `ENC:3:` prefix, a 12-byte nonce and the AAD context tag `plexichat.channel-message.v3`; `ENC:1:` / `ENC:2:` remain recognised as legacy prefixes. | `src/utils/encryption/channel_ratchet/manager.py`: `DEFAULT_MAX_MESSAGES_PER_INTERVAL = 1000`, `DEFAULT_MAX_INTERVAL_AGE_SECONDS = 86400`, `CONTEXT_TAG`, `NONCE_BYTES = 12`, `WIRE_VERSION = 3`, `WIRE_PREFIX`, `LEGACY_WIRE_PREFIXES`, and the `cfg.get("ratchet_max_messages", ...)` / `cfg.get("ratchet_max_age_seconds", ...)` fallbacks. | `...::test_ratchet_rotation_defaults_1000_msgs_or_86400s` |

These are runtime constants and configuration fallbacks; any product licensing
gate around the feature is outside this matrix.

### User data exports (DSAR)

| Claim | Authoritative source | Parity test |
| --- | --- | --- |
| Data-export routes live under `/api/v1/users/@me/data-export*`: `POST` create, `GET` list, `GET /{request_id}` status, `DELETE /{request_id}` cancel, `GET /{request_id}/download` download. | `src/api/routes/users/composer.py`: the five `router.post/get/delete` registrations; `src/api/routes/__init__.py`: `api_router.include_router(users_router, prefix="/users")`; `src/api/app.py`: `api_router` mounted at `config.api_prefix`. | `...::test_dsar_data_export_routes_and_rate_limit` |
| Creating an export is limited to **1 request per 24 hours** (86400 s) per user; the route documents `429` on breach. | `src/api/routes/users/dsar.py`: `@custom_rate_limit(config=RateLimitConfig(requests=1, window_seconds=86400))` on `request_data_export`; `src/api/routes/users/composer.py`: documented `429` response. | `...::test_dsar_data_export_routes_and_rate_limit` |

### Rate-limit defaults

| Scope | Requests | Window (s) | Burst | Hourly | Daily |
| --- | ---: | ---: | ---: | ---: | ---: |
| Global | 25000 | 60 | 5000 | — | — |
| Per user | 10000 | 60 | 2500 | 300000 | 5000000 |
| Per IP | 5000 | 60 | 1500 | 150000 | 1000000 |

All values are overridable through configuration. They are defined twice by
design: `src/config_defaults.py` holds the documented shipped defaults, and the
`app_config.get(..., fallback)` calls in `src/core/ratelimit/config.py`
(`_build_global_limit`, `_build_user_limit`, `_build_ip_limit`) enforce the same
numbers at runtime. The module docstring requires those fallbacks to stay
aligned. Bot and webhook multipliers are `1.5` and `1.0` respectively.

Parity test:
`src/tests/security/test_claim_parity.py::test_ratelimit_global_user_ip_defaults`.

See [Rate limits](rate-limits.md) and the
[rate limiting configuration reference](deployment/configuration/config-rate-limiting.md)
for route-level caps and override keys.

## Maintenance rules

1. Treat the source file in a row as the only source of truth; docs and tests
   follow it.
2. Change the source, the parity test and this matrix in one commit. A claim
   without a test is unverified; a test without a row is undiscoverable.
3. Keep the fully qualified test names exact. Renaming a test is a broken row
   until this page is updated.
4. Keep the checks AST/text based. Replacing them with runtime imports would
   make the matrix depend on a configured, running server.
5. When a claim is retired, delete its row and test rather than leaving a stale
   entry that no longer reflects committed behaviour.

## Related documentation

* [Security guide](security.md)
* [API authentication](api/authentication.md)
* [OAuth scopes](oauth-scopes.md)
* [WebSocket connection](websocket/connection.md)
* [Rate limits](rate-limits.md)
* [Configuration overview](configuration.md)
