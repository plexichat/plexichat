# Client development

Plexichat exposes two interfaces to client applications: a JSON REST API under the `/api/v1` prefix and a WebSocket gateway at `/gateway`. The prefix is the `api_prefix` default in `src/config_defaults.py`; the gateway is the `gateway_endpoint` route in `src/api/websocket/gateway.py`. REST requests carry a session token in the `Authorization: Bearer` header (`src/api/routes/auth/README.md`). Gateway clients mint a short-lived, single-use ticket with `POST /api/v1/auth/ws-ticket` (`src/api/routes/auth/sessions.py`) and send that ticket in the gateway `IDENTIFY` payload (`src/api/websocket/handlers/connection.py`).

This is the entry point for building custom clients, bots, and integrations. If you have not yet created an account, obtained a token, and made a first gateway connection, start with [getting started](../getting-started.md).

## Guides

| Guide | What it covers |
| --- | --- |
| [Build a custom client](building-a-client.md) | Registration, login and 2FA, inbound OAuth sign-in with PKCE, a REST wrapper, the gateway connection flow, intents and opcodes, state caching, message decryption, theming, data types, rate limits, and a complete example. |
| [WebSocket gateway guide](websocket.md) | The `/gateway` handshake (Identify, heartbeat, Resume), the opcode and intent reference, event payloads, voice signaling, connection resilience, close codes, and client examples. |
| [OAuth integration guide](oauth-integration.md) | Inbound sign-in with Google, GitHub, Microsoft, and GitLab using PKCE S256, provider setup, and why Plexichat is not an OAuth 2.0 authorization server. |

## Choose a path

- **Build a full client.** Follow [Build a custom client](building-a-client.md) from authentication through gateway integration and rendering.
- **Add real-time events.** Use the [WebSocket gateway guide](websocket.md). Lower-level protocol reference lives in the [gateway overview](../websocket/index.md), [connection flow](../websocket/connection.md), [opcodes](../websocket/opcodes.md), [intents](../websocket/intents.md), and [close codes](../websocket/close-codes.md). Server-side gateway settings are under [WebSocket configuration](../deployment/configuration/config-websocket.md).
- **Call the REST API.** See the [API reference](../api/index.md) for route groups and the [authentication API](../api/authentication.md) for login, sessions, and token shapes.
- **Add provider sign-in.** See [OAuth integration](oauth-integration.md). For scope semantics, see [OAuth scopes](../oauth-scopes.md).
- **Host the official web client.** See [Static client serving](../features/static-client.md) and [Static client configuration](../deployment/configuration/config-static-client.md), which describe serving the Vite build directly from the backend: release download, SHA-256 verification, cache and security headers, and rate limiting.
- **Build a bot.** See [Bot development](../bots/index.md).

## Supporting reference

- [Getting started](../getting-started.md) — account, token, first REST request, first gateway connection.
- [Data types](../data-types.md) — Snowflake IDs, timestamps, and common shapes used in API and gateway payloads.
- [Errors](../errors.md) — the standard error envelope and status-code handling.
- [Rate limits](../rate-limits.md) — REST limits and `429` retry handling.
- [Configuration overview](../configuration.md) and [default configuration reference](../default-config.md) — how `config.yaml` is discovered and merged, and the built-in defaults.
- [Voice API](../api/voice.md) — voice endpoints used alongside the voice gateway opcodes.
