# Claim → source → test matrix

This is the authoritative index of externally relevant runtime and security
claims about the Plexichat server. For every claim it records three things:

- the **claim**, stated as a client or operator can observe it;
- the **source of truth** — the code or shipped configuration that defines it;
- the **parity test** that fails if the code and this document drift apart.

The code is authoritative. This document and the parity tests describe the
code; they never define it. Do not derive behavior from release notes or
marketing copy — check the linked source. All paths below are relative to the
repository root, and identifiers in backticks are literal symbol, route, or
configuration names.

## How to read and maintain this matrix

- A claim is listed here only when it is externally observable: an HTTP path,
  a wire constant, a shipped default, or a security control.
- When a claim changes, update the code, this matrix, and its parity test in
  the same change. A passing test combined with a stale document is a bug in
  the test.
- "Licensed" behavior is a product gate layered above runtime defaults. The
  defaults, paths, and constants below remain verifiable in code regardless
  of the current license state.
- Every parity test named in the tables lives in
  `src/tests/security/test_claim_parity.py`. Run the whole matrix from the
  repository root with:

  ```bash
  python -m pytest src/tests/security/test_claim_parity.py -q
  ```

## HTTP surface and routing

| Claim | Source of truth | Parity test |
| --- | --- | --- |
| The WebSocket gateway is a top-level `GET` upgrade at `/gateway`, **not** at `/api/v1/gateway`. | `src/api/websocket/gateway.py` (`@router.websocket("/gateway")`); `src/api/websocket/__init__.py` (`get_router()` returns that router); `src/api/app.py` includes `gateway_router` with **no** prefix, while `api_router` is mounted with `prefix=config.api_prefix`. | `test_gateway_websocket_path_is_root_gateway_not_api_v1` |
| `GET /api/v1/ready` is a minimal liveness probe: it returns `{"status":"ready"}` with `Cache-Control: no-store` and runs no database, Valkey, or filesystem checks. | `src/api/routes/health.py` (`@router.get("/ready")`, `readiness_probe`); the health router is mounted at `config.api_prefix` in `src/api/app.py`; `src/api/config.py` defaults `api_prefix` to `/api/v1`. | `test_health_router_defines_health_and_ready_under_api_prefix_mount` |
| `GET /api/v1/health` is the detailed probe: status, version, and optional events loss metrics, queue-recreate state, and cross-worker listener state. | `src/api/routes/health.py` (`@router.get("/health")`, `health_check`, `HealthResponse`). | `test_health_router_defines_health_and_ready_under_api_prefix_mount` |
| The unprefixed `GET /health` is a proxy, not a second implementation: it calls the same `health_check` handler and marks the response `no-store`. | `src/api/app.py` (`health_redirect`, which imports `health_check` from `.routes.health`). | `test_root_health_path_proxies_to_api_health_handler` |

## OAuth and PKCE

| Claim | Source of truth | Parity test |
| --- | --- | --- |
| PKCE uses `S256` only; `plain` is not supported and a `code_challenge` is required. A non-`S256` method and a missing challenge are rejected with `400`. | `src/api/routes/auth/oauth.py` (`oauth_login_init`: rejects `code_challenge_method not in (None, "S256")`, requires the challenge, and sets `code_challenge_method` to `S256`); `src/core/auth/oauth/pkce.py` (`PKCEConfig.code_challenge_method = "S256"` and `_create_s256_challenge` using `hashlib.sha256`). | `test_oauth_state_cookie_name_and_pkce_constants`, `test_oauth_login_enforces_s256_and_requires_challenge` |
| The OAuth state cookie is named `plexichat_oauth_state`. It is `HttpOnly`, `Secure` according to `session_cookie_secure()`, `SameSite=Lax`, and scoped to `Path={api_prefix}/auth/oauth`. | `src/api/routes/auth/oauth.py` (`OAUTH_STATE_COOKIE` and `_oauth_cookie_params`). | `test_oauth_state_cookie_name_and_pkce_constants` |
| A client must **not** supply `code_verifier` at login/init; a provided verifier is rejected with `400`. The verifier is client-only and is required later at the callback, where PKCE verification happens. | `src/api/routes/auth/oauth.py` (`oauth_login_init` rejects a non-empty `code_verifier`; the callback requires `code_verifier` and calls `verify_pkce`). | `test_oauth_login_rejects_code_verifier_when_provided` |

## Channel ratchet

| Claim | Source of truth | Parity test |
| --- | --- | --- |
| The ratchet-update gateway opcode is `50`, named `GatewayOpcode.RATCHET_UPDATE`. | `src/api/websocket/opcodes.py` (`GatewayOpcode.RATCHET_UPDATE = 50`). | `test_ratchet_opcode_and_event_name_constants` |
| A ratchet interval rotates after `1000` messages **or** `86400` seconds (24 hours), whichever comes first. The tunables are `ratchet_max_messages` and `ratchet_max_age_seconds`. | `src/utils/encryption/channel_ratchet/manager.py` (`DEFAULT_MAX_MESSAGES_PER_INTERVAL = 1000`, `DEFAULT_MAX_INTERVAL_AGE_SECONDS = 86400`, and the config key lookups). | `test_ratchet_rotation_defaults_1000_msgs_or_86400s` |
| Ratchet-encrypted messages use the wire envelope `ENC:3:{interval_id}:{base64(nonce || ciphertext_with_tag)}`. Producing and consuming v3 envelopes is gated by the `channel_ratchet_encryption` license feature. | `src/utils/encryption/channel_ratchet/README.md` (wire format), `src/utils/encryption/channel_ratchet/gate.py` and `src/api/routes/channels/ratchet.py` (`ratchet_encryption_licensed()` gate). | `test_ratchet_rotation_defaults_1000_msgs_or_86400s` |

## Data subject access requests (DSAR)

| Claim | Source of truth | Parity test |
| --- | --- | --- |
| The data-export endpoints live under `/api/v1/users/@me/data-export*`: create (`POST`), list (`GET`), status (`GET /{request_id}`), cancel (`DELETE /{request_id}`), and download (`GET /{request_id}/download`). | `src/api/routes/users/composer.py` (route registrations), `src/api/routes/__init__.py` (users router mounted at `/users`), and `src/api/app.py` (API router mounted at `config.api_prefix`). | `test_dsar_data_export_routes_and_rate_limit` |
| Creating an export is limited to `1` request per `24h` (`86400` seconds) per user. | `src/api/routes/users/dsar.py` (`@custom_rate_limit(config=RateLimitConfig(requests=1, window_seconds=86400))` on `request_data_export`). | `test_dsar_data_export_routes_and_rate_limit` |

## Shipped rate-limit defaults

The limits below are fallback defaults. They are overridable through the
`rate_limiting.*` configuration keys, and the same values are mirrored in the
shipped configuration so a missing key cannot silently change behavior.

| Tier | Shipped default | Source of truth | Parity test |
| --- | --- | --- | --- |
| Global | `25000` requests per `60s`, token-bucket burst `5000` | `src/core/ratelimit/config.py` (`_build_global_limit`), `src/config_defaults.py` (`rate_limiting.global`) | `test_ratelimit_global_user_ip_defaults` |
| User | `10000` requests per `60s`, burst `2500`; hourly `300000`; daily `5000000` | `src/core/ratelimit/config.py` (`_build_user_limit`), `src/config_defaults.py` (`rate_limiting.user`) | `test_ratelimit_global_user_ip_defaults` |
| IP | `5000` requests per `60s`, burst `1500`; hourly `150000`; daily `1000000` | `src/core/ratelimit/config.py` (`_build_ip_limit`), `src/config_defaults.py` (`rate_limiting.ip`) | `test_ratelimit_global_user_ip_defaults` |

## Verify a claim against a running server

With the server running and `BASE_URL` pointing at its root, the two health
claims above can be checked directly (the gateway claim requires a WebSocket
client rather than `curl`):

```bash
curl -fsS "$BASE_URL/api/v1/ready"   # {"status":"ready"}
curl -fsS "$BASE_URL/health"         # detailed health payload
```

The parity suite is the faster, deterministic check and needs no running
server:

```bash
python -m pytest src/tests/security/test_claim_parity.py -q
```

## Related documentation

- [Security overview](security.md)
- [OAuth scopes](oauth-scopes.md)
- [Rate limits](rate-limits.md)
- [WebSocket gateway](websocket/README.md)
- [Default configuration](default-config.md)
- [API authentication](api/authentication.md)
- [Feature licensing](features.md)
- [Documentation index](index.md)
