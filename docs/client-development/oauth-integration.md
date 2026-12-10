# OAuth integration

Plexichat uses OAuth 2.0 in two distinct roles. They are easy to confuse, so this guide keeps them separate:

1. **Plexichat as an OAuth/OIDC client.** Users sign in to Plexichat with Google, GitHub, Microsoft, or GitLab. This is a public HTTP API implemented in `src/api/routes/auth/oauth.py` and backed by `src/core/auth/oauth/`.
2. **Plexichat as an OAuth 2.0 authorization server.** A third-party application obtains an access token acting for a Plexichat user. The authorization-code and refresh-token grants are implemented by `OAuth2Flow` in `src/core/applications/oauth/flows.py` and are reachable through the application layer in Python.

> **Current state.** `src/api/routes/` does not expose `GET /oauth2/authorize` or `POST /oauth2/token`. The string `/oauth2/authorize` is the default value of the `authorization_endpoint` config key used to **build** an authorization URL (`src/core/applications/manager/base.py`); it is not a served route. Do not send clients to it. The "Application authorization" section below is a Python API, not an HTTP endpoint.

## Inbound provider sign-in (HTTP API)

All paths below are relative to the API prefix (`/api/v1` by default), so the full login route is `GET /api/v1/auth/oauth/{provider}/login`. The complete request and response schemas are also documented in the [Authentication API](../api/authentication.md).

### Supported providers and requested scopes

The provider endpoints and scopes are defined in `src/api/routes/auth/oauth_config.py`:

| Provider | Authorization URL | Token URL | Scopes requested | PKCE | OIDC nonce |
|---|---|---|---|---|---|
| `google` | `https://accounts.google.com/o/oauth2/v2/auth` | `https://oauth2.googleapis.com/token` | `openid email profile` | Yes | Yes |
| `github` | `https://github.com/login/oauth/authorize` | `https://github.com/login/oauth/access_token` | `read:user user:email` | Yes | No |
| `microsoft` | `https://login.microsoftonline.com/common/oauth2/v2.0/authorize` | `https://login.microsoftonline.com/common/oauth2/v2.0/token` | `openid email profile User.Read` | Yes | Yes |
| `gitlab` | `https://gitlab.com/oauth/authorize` | `https://gitlab.com/oauth/token` | `read_user openid profile email` | Yes | Yes |

These are the scopes Plexichat asks the **identity provider** for during sign-in. They are unrelated to the application authorization scopes catalogued on the [OAuth scopes](../oauth-scopes.md) page.

### Configure a provider

Credentials and security settings live under `oauth` in `config.yaml`. The defaults shown here come from `src/config_defaults.py`; only the `client_id`/`client_secret` values and the redirect allow-list are deployment-specific.

```yaml
oauth:
  state_ttl_seconds: 600
  state_token_bytes: 32
  nonce_token_bytes: 32
  cleanup_on_verify: true
  max_states_per_ip: 10
  state_cookie_required: true
  pkce_enabled: true
  pkce:
    verifier_length: 64
    min_verifier_length: 43
    max_verifier_length: 128
  allow_localhost_redirects: false
  google:
    client_id: "your-google-client-id"
    client_secret: "your-google-client-secret"
    allowed_redirect_uris:
      - "https://app.example.com/oauth/callback"
  github:
    client_id: "your-github-client-id"
    client_secret: "your-github-client-secret"
    allowed_redirect_uris:
      - "https://app.example.com/oauth/callback"
```

Add `microsoft:` (and `gitlab:`, which has no default credential block) with the same keys. Register the **exact** callback URL you will send as `redirect_uri` at the provider and in `allowed_redirect_uris`.

### The redirect URI allow-list

`_redirect_uri_is_allowed()` in `src/api/routes/auth/oauth.py` uses literal string equality against `oauth.<provider>.allowed_redirect_uris`. There is no trailing-slash folding, case folding, prefix or substring matching, and entries containing wildcard characters (`*[]{}()|\^$+`) are never treated as patterns. The same check runs on login init and on callback. Loopback origins (`http://127.0.0.1:8000`, `http://localhost:8000` and their `https` forms) are added only when `oauth.allow_localhost_redirects` is explicitly enabled.

### Step 1 — create a PKCE pair in the client

The browser (public client) generates the verifier and keeps it secret. The server only stores the challenge. `generate_pkce_pair()` in `src/core/auth/oauth/pkce.py` returns a `PKCEChallenge` whose challenge is `BASE64URL(SHA256(verifier))` with `code_challenge_method = "S256"`:

```python
from src.core.auth.oauth import generate_pkce_pair

pair = generate_pkce_pair()
print(pair.code_challenge)        # send to the login endpoint
print(pair.code_challenge_method) # S256
print(pair.code_verifier)         # keep in the browser; send only at callback
```

A verifier is 43–128 unreserved characters (`A-Z a-z 0-9 - . _ ~`); a S256 challenge is exactly 43 such characters. `generate_pkce_pair()` draws 64 random bytes by default (clamped to 32–96) and base64url-encodes them without padding.

### Step 2 — start the flow

```bash
curl -iG 'http://localhost:8000/api/v1/auth/oauth/google/login' \
  --data-urlencode 'redirect_uri=https://app.example.com/oauth/callback' \
  --data-urlencode 'code_challenge=<pair.code_challenge>' \
  --data-urlencode 'code_challenge_method=S256'
```

| Query parameter | Required | Notes |
|---|---|---|
| `redirect_uri` | Yes | Must exactly match an allow-list entry for this provider. |
| `code_challenge` | Yes when PKCE is enabled | S256 challenge, 43–128 unreserved characters. All four built-in providers support PKCE and `oauth.pkce_enabled` defaults to `true`. |
| `code_challenge_method` | No | `S256` if supplied; anything else returns `400`. |
| `code_verifier` | Never | Sending it at init returns `400`; the verifier is a client secret. |

The response is an `OAuthLoginResponse`:

```json
{
  "url": "https://accounts.google.com/o/oauth2/v2/auth?client_id=...&response_type=code&scope=openid+email+profile&state=...",
  "auth_url": "https://accounts.google.com/o/oauth2/v2/auth?client_id=...&response_type=code&scope=openid+email+profile&state=...",
  "state": "the-raw-state-token"
}
```

`url` and `auth_url` are identical; `auth_url` is the field web clients consume. The endpoint also sets a short-lived cookie named `plexichat_oauth_state` with `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/api/v1/auth/oauth` and `Max-Age` equal to `oauth.state_ttl_seconds` (600 by default). The state token travels to the provider as the `state` parameter, and for OIDC providers a `nonce` parameter is included too.

### Step 3 — complete the flow

The provider redirects the browser to your `redirect_uri` with `code` and `state`. Post those values back, along with the original `redirect_uri` and the client-held verifier:

```bash
curl -i -X POST 'http://localhost:8000/api/v1/auth/oauth/google/callback' \
  -H 'Content-Type: application/json' \
  -H 'Cookie: plexichat_oauth_state=<the-raw-state-token>' \
  -H 'X-Plexichat-Token-Mode: bearer' \
  -d '{
        "code": "<code from the provider>",
        "state": "<the-raw-state-token>",
        "redirect_uri": "https://app.example.com/oauth/callback",
        "code_verifier": "<pair.code_verifier>"
      }'
```

A browser sends the state cookie automatically; the explicit `Cookie` header above is only for reproducing the request with `curl`. Omit `X-Plexichat-Token-Mode: bearer` in a browser: the session is then delivered solely as an HttpOnly `__Host-plexichat_token` cookie (legacy `plexichat_token` when `Secure` is disabled).

The callback checks, in order: field size and verifier alphabet bounds; the redirect URI allow-list; the stored state (provider, redirect URI, expiry, atomic single-use consumption); the state cookie via `hmac.compare_digest` when `state_cookie_required` is true; the PKCE verifier via `verify_pkce()`; then it exchanges the code at the provider's token endpoint, verifies the OIDC ID token and nonce, fetches user info, requires a verified email address, and calls the auth layer. A successful response is a `LoginResponse`:

```json
{
  "status": "success",
  "token": null,
  "user": { "...": "..." },
  "expires_in": 3600
}
```

`token` is `null` in cookie mode and carries the raw session token only with the bearer opt-in header. If the user still needs a second factor, the response instead has `status: "two_factor_required"`, `challenge_token`, `methods` and `expires_in` (the 300-second challenge lifetime).

### Error responses

Errors use the standard envelope `{"detail": {"error": {"code": ..., "message": "..."}}}`.

| Status | Cause |
|---|---|
| `400` | Unknown/malformed `redirect_uri`, missing or malformed `code_challenge`, non-`S256` method, `code_verifier` at init, an unverified provider email, or a state/state-cookie/PKCE failure (uniform message `Security verification failed`). |
| `401` | Token exchange, user-info fetch, ID-token validation, or nonce mismatch failure. |
| `404` | Provider is not one of `google`, `github`, `microsoft`, `gitlab`. |
| `429` | Too many pending states for this IP (`oauth.max_states_per_ip`, default 10). |
| `500` | Provider credentials not configured, or the auth module is unavailable. |

## Application authorization (core Python API)

`OAuth2Flow` in `src/core/applications/oauth/flows.py` implements the OAuth 2.0 authorization-code grant and refresh-token rotation. It operates on the `app_applications`, `app_oauth_codes` and `app_oauth_tokens` tables and is instantiated by `ApplicationManager` with the `applications.oauth` config block (`token_expiry_seconds: 604800`, `code_expiry_seconds: 600`, `refresh_enabled: true`, and an opt-in `pkce_enabled` that defaults to `false` for this flow — note this is a different key from the inbound `oauth.pkce_enabled`).

### Scopes

An application requests a subset of the ten scopes defined in `src/core/applications/oauth/scopes.py`: `identify`, `email`, `guilds`, `guilds.join`, `guilds.members.read`, `bot`, `applications.commands`, `applications.commands.update`, `messages.read`, `webhook.incoming`. `guilds.members.read` and `messages.read` are privileged; `bot` is the bot-install scope. See [OAuth scopes](../oauth-scopes.md) for descriptions. A request must contain at least one and at most 20 scopes, and every scope must be both globally valid and inside the application's own `allowed_scopes` ceiling.

### Redirect URIs

An application registers `redirect_uris`; authorization requests and code issuance both require an exact literal match against that list (`require_exact_redirect_match()` in `src/core/applications/validation.py`). `require_oauth_redirect_url()` requires HTTPS except for loopback HTTP hosts, rejects fragments and userinfo-bearing URLs, and wildcard entries are ignored rather than expanded.

### Tokens and the token response

`src/core/applications/oauth/tokens.py` formats credentials as `<type>.<id>.<secret>`: `auth.` for codes, `access.` for access tokens, `refresh.` for refresh tokens and `int.` for interaction tokens. Only the random secret is SHA-256 hashed for storage; verification uses `secrets.compare_digest`. `ApplicationManager.exchange_code()` and `refresh_token()` return the same shape:

```json
{
  "access_token": "access.<id>.<secret>",
  "refresh_token": "refresh.<id>.<secret>",
  "token_type": "Bearer",
  "expires_in": 604800,
  "scope": "identify email"
}
```

`refresh_token` is omitted when `applications.oauth.refresh_enabled` is false. Codes and refresh tokens are single-use: the conditional `UPDATE ... WHERE used = 0` / `WHERE revoked = 0` must report a real row count or the exchange fails closed. `verify_access_token()` verifies the secret hash before expiry, updates `last_used_at`, and returns `token_id`, `application_id`, `user_id`, `scopes` and `expires_at`.

### Example: authorization code with PKCE

There are no HTTP routes for this flow. The following uses the authoritative `OAuth2Flow` object (the `db` handle is the application database instance):

```python
from src.core.applications.oauth import OAuth2Flow
from src.core.auth.oauth import generate_pkce_pair

flow = OAuth2Flow(db, {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
    "pkce_enabled": True,
    "authorization_endpoint": "/oauth2/authorize",
})
pair = generate_pkce_pair()

# Build the URL you send to the user's browser.
url = flow.generate_authorization_url(
    application_id=123,
    redirect_uri="https://client.example.com/oauth/callback",
    scopes=["identify", "email"],
    state="random-csrf-string",
    code_challenge=pair.code_challenge,
    code_challenge_method="S256",
)

# After the user consents, create the code bound to that challenge.
code = flow.create_authorization_code(
    application_id=123,
    user_id=456,
    redirect_uri="https://client.example.com/oauth/callback",
    scopes=["identify", "email"],
    code_challenge=pair.code_challenge,
    code_challenge_method="S256",
)

# Exchange it; the verifier is mandatory for a PKCE-bound code.
tokens = flow.exchange_code(
    application_id=123,
    client_secret="<client secret>",
    code=code.code,
    redirect_uri="https://client.example.com/oauth/callback",
    code_verifier=pair.code_verifier,
)
info = flow.verify_access_token(tokens.access_token)
```

Once a challenge is bound to a code there is no downgrade path: exchange requires the verifier even if `pkce_enabled` is later turned off. The module-level helpers in `src.core.applications` (`generate_oauth_url`, `exchange_code`, `refresh_token`, `revoke_token`) wrap the same manager but do not expose the PKCE arguments; use `OAuth2Flow` or `ApplicationManager` when you need PKCE.

## Security model

These properties are enforced in code, not just recommended:

- **State.** `create_oauth_state()` generates 32 random bytes with `secrets.token_urlsafe`, stores only the SHA-256 hash in `auth_oauth_states`, binds it to one provider and one `redirect_uri`, expires it after 600 seconds, and consumes it with an atomic `UPDATE ... WHERE used = 0` that fails closed on an unknown row count. Pending states are capped per IP, with the check folded into the INSERT so concurrent callers cannot exceed the cap.
- **State cookie.** The browser that started the flow must present the matching `plexichat_oauth_state` cookie. Comparisons are constant time and failures return a single uniform message so an attacker cannot probe state validity.
- **PKCE.** Only `S256` is accepted; `plain` is rejected. The verifier is never minted or stored by the server, never accepted at login init, and is hashed and compared in constant time at callback or code exchange.
- **OIDC ID tokens.** Only `RS256`, `ES256` and `PS256` are accepted; `iss`, `aud`/`azp`, `exp`, `iat`, `nbf` and `sub` are bounded and checked, and the bound `nonce` must match the ID token claim before login proceeds.
- **Secrets and tokens.** Provider and client secrets, authorization codes, access tokens and refresh tokens are compared as SHA-256 digests with `secrets.compare_digest`. Revocation requires the real token secret and optionally verifies ownership.

## Related pages

- [Authentication API](../api/authentication.md)
- [API reference](../api/index.md)
- [OAuth scopes](../oauth-scopes.md)
- [Client development index](index.md)
- [Authentication configuration](../deployment/configuration/config-authentication.md)
- [Permissions](../end-user/permissions.md)
- [RFC 6749 — OAuth 2.0](https://tools.ietf.org/html/rfc6749)
- [RFC 7636 — PKCE](https://tools.ietf.org/html/rfc7636)
