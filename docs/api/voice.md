# Voice API

The Voice API provides the metadata and signaling needed to run real-time
voice. It has two surfaces:

- **REST endpoints** for WebRTC ICE configuration, voice-channel connection
  metadata, and sending/uploading voice messages.
- **A WebSocket gateway protocol** for joining channels, exchanging SDP and
  ICE candidates, reporting speaking state, and broadcasting voice state.

Actual media is forwarded by a Selective Forwarding Unit (SFU); audio never
flows through the REST endpoints. See [SFU backends](#sfu-backends) and the
[voice configuration reference](../deployment/configuration/config-voice.md).

**Base URL**: `https://api.plexichat.com/api/v1`

For development use `http://localhost:8000/api/v1`. All REST paths below are
relative to the API prefix `api.api_prefix`, which defaults to `/api/v1`
(`src/config_defaults.py`). The gateway is a separate root-level WebSocket
route at `/gateway`, not under the API prefix.

## Authentication

All REST endpoints require `Authorization: Bearer <token>`. Routes resolve the
caller through `get_current_user` (`src/api/middleware/authentication.py`);
bot tokens are accepted for the read endpoints, but voice-message publishing
additionally requires a user token (`require_user_token` in
`src/api/routes/features/voice.py`). See [Authentication](authentication.md).

Gateway voice opcodes require an identified connection. An unidentified socket
is closed with `4003` (`NOT_AUTHENTICATED`). The gateway validates the browser
`Origin` header (and an optional handshake token) before accepting the
upgrade; see [Gateway connection](../websocket/connection.md).

## Error envelope

Errors use the standard `ErrorResponse` envelope
(`src/api/schemas/common.py`):

```json
{
  "error": {
    "code": 403,
    "message": "Access denied"
  }
}
```

`code` is an integer that mirrors the HTTP status; `message` is a
human-readable detail. Voice features deliberately return static messages
instead of echoing exception text. See [Errors](../errors.md).

---

## REST endpoints

### GET /voice/ice-servers

Return STUN and TURN servers with credentials for WebRTC negotiation. The list
comes from the deployment's `voice` settings
(`voice.stun_urls`, `voice.turn_urls`, `voice.turn_username`,
`voice.turn_credential`, `voice.turn_secret`, `voice.turn_ttl`;
`src/config_defaults.py`). It is built by
`signaling.get_ice_servers(user_id)`, which does **not** mint a session or a
media token (`src/core/voice/signaling/manager/connection_mixin.py`).

The response is cached for 300 seconds with a 2-second L1 tier, keyed per
authenticated principal (bots get a separate namespace so their TURN
credentials cannot collide with their owner's session). Every URL is validated
and capped by `sanitize_ice_servers` (`src/core/voice/boundaries.py`): only
`stun`, `stuns`, `turn` and `turns` schemes are allowed, credentials embedded
in URLs are rejected, at most 16 servers and 8 URLs per server are returned,
and invalid entries are dropped. If nothing remains, public STUN defaults are
returned. A signaling `RuntimeError` (module not initialized) also falls back
to public STUN defaults; any other error surfaces as a real failure.

**Response `200 OK`**

```json
{
  "ice_servers": [
    {
      "urls": ["stun:stun.l.google.com:19302", "stun:stun1.l.google.com:19302"],
      "username": null,
      "credential": null
    },
    {
      "urls": ["turn:turn.example.com:3478"],
      "username": "turnuser",
      "credential": "turnpass"
    }
  ]
}
```

| Field | Type | Description |
|---|---|---|
| `ice_servers` | array | `ICEServerConfig` objects (`src/api/schemas/voice.py`) |
| `ice_servers[].urls` | string[] | STUN or TURN URLs |
| `ice_servers[].username` | string or null | TURN username, when configured |
| `ice_servers[].credential` | string or null | TURN credential, when configured |

| Status | Message | Meaning |
|---|---|---|
| `401` | `Invalid or expired token` | Missing or invalid bearer token |
| `500` | `Internal server error` | Unexpected server error |

```bash
curl -sS http://localhost:8000/api/v1/voice/ice-servers \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

### GET /voice/channels/{channel_id}/info

Return connection metadata for a voice channel: session ID, recommended
bitrate, and ICE servers. Issuing this metadata requires the `voice.connect`
permission for the channel; a successful call also mints a short-lived
media-plane bearer token and prunes the token registry. Because a read verb
performs a state change, requests carrying `Sec-Fetch-Site: cross-site` are
rejected.

**Path parameters**

| Field | Type | Description |
|---|---|---|
| `channel_id` | string | Numeric snowflake ID; a non-numeric value returns `400` |

**Response `200 OK`**

```json
{
  "channel_id": "123456789012345678",
  "session_id": "sess_abc123def456",
  "ice_servers": [
    {
      "urls": ["stun:stun.l.google.com:19302"],
      "username": null,
      "credential": null
    }
  ],
  "bitrate": 64000
}
```

| Field | Type | Description |
|---|---|---|
| `channel_id` | string | Snowflake channel ID (`SnowflakeID` serializes as a string) |
| `session_id` | string | Voice session ID, at most 128 control-free characters |
| `ice_servers` | array | ICE servers for this channel, sanitized as above |
| `bitrate` | integer | Recommended bitrate in bits/s; supported range `8000`–`384000`, default `64000` |

| Status | Message | Meaning |
|---|---|---|
| `400` | `Invalid channel ID` | `channel_id` is not numeric |
| `401` | `Invalid or expired token` | Not authenticated |
| `403` | `Cross-site state-changing request rejected` | `Sec-Fetch-Site: cross-site` |
| `403` | `Access denied` | Lacking `voice.connect` or not connected to the channel |
| `404` | `Channel not found` | Voice channel does not exist |
| `500` | `Internal server error` | Unexpected error |
| `503` | `Voice signaling service currently unavailable` | Signaling module not initialized |

```bash
curl -sS http://localhost:8000/api/v1/voice/channels/123456789012345678/info \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

### POST /features/voice-messages

Publish a voice message from client-supplied attachment metadata. Voice
messages are sent through the messaging service with content `"Voice message"`
and the attachment recorded on the resulting message.

**Request body** (`VoiceMessageRequest`)

| Field | Type | Rules |
|---|---|---|
| `conversation_id` | string | Required numeric snowflake |
| `channel_id` | string or null | Optional numeric snowflake |
| `server_id` | string or null | Optional numeric snowflake |
| `duration_ms` | integer | `1`–`600000` (10 minutes) |
| `filename` | string | `1`–`255` characters, no control characters |
| `content_type` | string | `audio/webm`, `audio/ogg`, `audio/mp3`, `audio/mpeg`, `audio/wav`, `audio/x-wav`, `audio/opus` |
| `size` | integer | Greater than `0`, at most 10 MiB |
| `url` | string | At most 2048 chars; `/api/v1/media/`, `/media/`, `/uploads/` prefix or absolute `http(s)` URL |
| `waveform` | string or null | Base64 waveform, at most 8192 chars, no control characters |

The filename extension must be one of `webm`, `ogg`, `mp3`, `wav`, `opus`.
External storage URLs are screened with DNS resolution: loopback, private,
CGNAT, NAT64 and other non-public targets are rejected, as are URLs with
credentials or a literal backslash in the authority. The caller must be a
conversation participant and hold `messages.send` on the backing channel;
unresolvable permission data denies the request.

**Response `200 OK`**

```json
{
  "success": true,
  "voice_message": {
    "filename": "voice_42_1710000000000.opus",
    "content_type": "audio/opus",
    "size": 81920,
    "url": "/api/v1/media/voice_42_1710000000000.opus",
    "metadata": {"duration_ms": 3200},
    "message_id": "987654321098765432"
  }
}
```

All snowflake IDs in `voice_message` are serialized as strings.

| Status | Message | Meaning |
|---|---|---|
| `400` | `Invalid ...` / `Invalid voice message data` | Validation or SSRF failure |
| `401` | `Invalid or expired token` | Not authenticated, or bot token used |
| `403` | `Not a participant in this conversation` | Participation or `messages.send` check failed |

```bash
curl -sS -X POST http://localhost:8000/api/v1/features/voice-messages \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
        "conversation_id": "987654321098765432",
        "duration_ms": 3200,
        "filename": "voice.opus",
        "content_type": "audio/opus",
        "size": 81920,
        "url": "/api/v1/media/voice.opus"
      }'
```

### POST /features/voice-messages/upload

Upload the audio first and let the media module mint the attachment URL,
then publish the voice message. Use this instead of supplying a `url` yourself.

**Form fields**

| Field | Type | Rules |
|---|---|---|
| `conversation_id` | string (form) | Required numeric snowflake |
| `duration_ms` | integer (form) | Greater than `0`, at most `600000` |
| `audio` | file | `audio/webm`, `audio/ogg`, `audio/mp3`, `audio/mpeg`, `audio/wav`, `audio/x-wav`, `audio/opus`; at most 10 MiB, non-empty |
| `waveform` | string or null (form) | Base64 waveform, at most 8192 chars |

The same participant and `messages.send` gate applies. If media storage is
unavailable the request fails with `500` (`Media storage unavailable`) rather
than embedding the audio bytes in a `data:` URL. The success response has the
same `{ "success": true, "voice_message": { ... } }` shape as the JSON variant.

| Status | Message | Meaning |
|---|---|---|
| `400` | `Invalid ...` | Invalid content type, empty/oversized file, or bad duration |
| `401` | `Invalid or expired token` | Not authenticated, or bot token used |
| `403` | `Not a participant in this conversation` | Participation or `messages.send` check failed |
| `500` | `Media storage unavailable` / `Failed to store audio file` | Storage failure |

```bash
curl -sS -X POST http://localhost:8000/api/v1/features/voice-messages/upload \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -F "conversation_id=987654321098765432" \
  -F "duration_ms=3200" \
  -F "audio=@voice.opus;type=audio/opus"
```

---

## Gateway voice signaling

Voice media negotiation happens on the WebSocket gateway at `/gateway`
(`ws://localhost:8000/gateway` in development, `wss://<host>/gateway` in
production). After `IDENTIFY`, clients send voice opcodes as
`{"op": <number>, "d": <payload>}` frames. The opcode registry lives in
`src/api/websocket/opcodes.py`.

| Op | Name | Direction | Purpose |
|---|---|---|---|
| `4` | `VOICE_STATE_UPDATE` | client + server | Send self-mute/deaf/video/stream and recording consent; receive voice-state dispatches |
| `20` | `VOICE_CONNECT` | client → server | Join a voice channel (`channel_id`) |
| `21` | `VOICE_DISCONNECT` | client → server | Leave the current voice channel |
| `22` | `VOICE_SDP_OFFER` | client → server | Send an SDP offer to the SFU |
| `23` | `VOICE_SDP_ANSWER` | both | Server reply to an offer; also accepted from clients |
| `24` | `VOICE_ICE_CANDIDATE` | client → server | Trickle an ICE candidate |
| `25` | `VOICE_SPEAKING` | client + server | Send `speaking`/`volume`; receive peers' speaking indicators |
| `26` | `VOICE_QUALITY` | client → server | Report a quality hint for the channel |

All IDs in gateway payloads are strings. A failed opcode reports a gateway
close code rather than a successful-looking no-op: `4003` when unauthenticated,
`4002` for a malformed or missing payload, `4000` for a handler failure. See
[Gateway opcodes](../websocket/opcodes.md) and
[Close codes](../websocket/close-codes.md).

### Joining and leaving

```json
{"op": 20, "d": {"channel_id": "123456789012345678"}}
```

`VOICE_CONNECT` joins the database voice state and creates the signaling/SFU
connection. `VOICE_DISCONNECT` tears down the SFU room, peer, transport and
media token as well as the database state. Both broadcast a voice-state
update to the channel's visible members.

### Voice state and consent

```json
{"op": 4, "d": {
  "channel_id": "123456789012345678",
  "self_mute": true,
  "self_deaf": false,
  "self_video": false,
  "self_stream": false,
  "consented": true
}}
```

Omitted booleans are left unchanged; they are not treated as `false`.
`consented: true` grants recording consent and `consented: false` revokes it;
absent or unknown values change nothing. A user in channel A cannot spoof a
state event into channel B — the recipient audience is derived from the
authoritative database voice state.

The resulting event is delivered as a dispatch requiring the
`GUILD_VOICE_STATES` intent:

```json
{"op": 0, "t": "VOICE_STATE_UPDATE", "d": {
  "user_id": "111111111111111111",
  "channel_id": "123456789012345678",
  "guild_id": "222222222222222222",
  "self_mute": true,
  "self_deaf": false,
  "mute": false,
  "deaf": false,
  "suppress": false
}}
```

See [Gateway events](../websocket/events.md) and
[Intents](../websocket/intents.md).

### Speaking indicators

```json
{"op": 25, "d": {
  "channel_id": "123456789012345678",
  "speaking": true,
  "volume": 0.5
}}
```

`volume` is clamped to a safe range. A speaking frame refreshes the signaling
idle clock so quiet-but-active calls are not swept. Peers receive a raw opcode
frame (intents do not gate raw frames), excluding the sender:

```json
{"op": 25, "d": {
  "user_id": "111111111111111111",
  "channel_id": "123456789012345678",
  "speaking": true,
  "volume": 0.5
}}
```

The speaker must be in the channel reported by their authoritative voice
state; otherwise no frame is sent. Recipients are resolved through the servers
module with the same visibility filter as voice-state fan-out, so a
non-member never receives the frame.

### Quality hints

```json
{"op": 26, "d": {
  "channel_id": "123456789012345678",
  "quality": "good"
}}
```

Quality hints feed the shared quality store used by the bandwidth estimator.
Reported metrics are bounded: bitrate is clamped to `8000`–`384000`,
packet loss/jitter/round-trip time to `0`–`100000`, score to `0`–`10`, and
quality level to `excellent`, `good`, `fair`, `poor` or `critical`.

---

## Permissions and participants

- **Joining** a voice channel requires the per-channel `voice.connect`
  permission. Credential issuance re-checks it, and a minted media token is
  re-validated against the live grant at redemption, so a member who loses the
  permission cannot keep using an old token. An unevaluable check fails closed.
- **Speaking/streaming** and screen share are per-channel rights
  (`voice.speak`); moderators additionally need `voice.mute_members`,
  `voice.deafen_members` and `voice.move_members`.
- **Voice messages** require conversation participation and `messages.send`
  on the backing channel (see [Messages](messages.md)).
- **Audience**: voice-state and speaking dispatches reach visible members of
  the channel only; blocked recipients are excluded. Participant counts are
  clamped to `100` per channel. Room size limits are enforced by the SFU; tier
  quotas such as `max_voice_minutes_per_day` live in
  `user_features.rate_limit_tiers`. See
  [Permissions](../end-user/permissions.md).

## SFU backends

Media is relayed by one of four SFU adapters selected with `voice.sfu_backend`
(default `aiortc`, `src/config_defaults.py` and
`src/core/voice/signaling/sfu/__init__.py`):

| Backend | Description |
|---|---|
| `aiortc` | In-process pure-Python WebRTC SFU (default, recommended for development) |
| `mediasoup-ws` | WebSocket adapter for a mediasoup-demo server |
| `mediasoup` | REST adapter for a custom mediasoup server |
| `janus` | REST adapter for Janus Gateway |

Related config keys are `voice.mediasoup_url`, `voice.janus_url`, the STUN/TURN
settings above, and `voice.acoustic_defense`. There are no
`max_bitrate`/`max_participants_per_channel` keys — configure bitrate and room
size in the SFU. See [Voice configuration](../deployment/configuration/config-voice.md).

## Scopes and rate limits

- The voice REST routes authenticate with a bearer token; the gateway
  `VOICE_STATE_UPDATE` event requires the `GUILD_VOICE_STATES` intent.
  For data export, the DSAR scope `voice` covers voice state, voice calls where
  the user is the initiator or a consented participant, call artifacts, and
  transcript artifacts. See [OAuth scopes](../oauth-scopes.md).
- `GET /voice/ice-servers` is cached for 300 seconds (2-second L1), so clients
  should treat ICE settings as runtime data rather than static configuration.
- Gateway opcodes are throttled per connection over a 10-second window:
  `VOICE_CONNECT` 5, `VOICE_STATE_UPDATE` 20, `VOICE_DISCONNECT` 10,
  `VOICE_SDP_OFFER` 10, `VOICE_SDP_ANSWER` 10, `VOICE_ICE_CANDIDATE` 50,
  `VOICE_QUALITY` 10. `VOICE_SPEAKING` has a 200/10s ceiling and is additionally
  bounded by the signaling idle sweeper. Exceeding a limit closes the socket
  with `4008` (`RATE_LIMITED`). See [Rate limits](../rate-limits.md).

## Response schemas

All schemas are in `src/api/schemas/voice.py` and
`src/api/schemas/common.py`:

| Schema | Fields |
|---|---|
| `ICEServerConfig` | `urls: string[]`, `username: string?`, `credential: string?` |
| `ICEServersResponse` | `ice_servers: ICEServerConfig[]` |
| `VoiceChannelInfoResponse` | `channel_id: SnowflakeID`, `session_id: string`, `ice_servers: ICEServerConfig[]`, `bitrate: int` |
| `ErrorResponse` | `error: { code: int, message: string }` |

Snowflake IDs are strings in JSON. See [Data types](../data-types.md).

## Client walkthrough

1. `GET /voice/ice-servers` to bootstrap ICE/TURN configuration.
2. Connect to `/gateway`, `IDENTIFY`, then send `VOICE_CONNECT`.
3. `GET /voice/channels/{channel_id}/info` for the session ID and bitrate, and
   exchange `VOICE_SDP_OFFER` / `VOICE_SDP_ANSWER` / `VOICE_ICE_CANDIDATE`.
4. Send periodic `VOICE_SPEAKING` frames and listen for peers' speaking and
   `VOICE_STATE_UPDATE` events.
5. Send `VOICE_DISCONNECT` when leaving; re-fetch ICE servers after config
   changes instead of caching them permanently.

## Related documentation

- [API index](index.md) and [API overview](README.md)
- [Authentication](authentication.md) and [Errors](../errors.md)
- [Gateway connection](../websocket/connection.md),
  [Opcodes](../websocket/opcodes.md), [Events](../websocket/events.md)
- [Voice configuration](../deployment/configuration/config-voice.md)
- [Data types](../data-types.md) and [Rate limits](../rate-limits.md)
