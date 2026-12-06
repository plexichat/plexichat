# Database and encryption reference

Plexichat stores most records as ordinary columns in SQLite (or Postgres in
supported deployments). A defined set of columns holds sensitive values as
ciphertext instead. This page describes the on-disk formats, the keyring and
blind-index primitives, and where encrypted columns live. It reflects what the
committed code does today; the authoritative DDL is the per-module schema
files listed under [Schema source of truth](#schema-source-of-truth).

For keyring files, KEK resolution and rotation, see [Keyrings and KEK
management](keyrings.md). For database connection configuration, see
[Database configuration](deployment/configuration/config-database.md) and the
[Default configuration reference](default-config.md).

## Encryption primitives

General-purpose field encryption goes through `EncryptionManager` in
`src/utils/encryption/`. Its AES-256-GCM implementation is `CryptoMixin` in
`src/utils/encryption/core/crypto.py`, which uses
`cryptography.hazmat.primitives.ciphers.aead.AESGCM`.

### Generic envelope

`encrypt_data(value, key=None, context=None)` produces:

```text
ENC:<version>:<base64(nonce || ciphertext || tag)>
```

* `nonce` is 12 random bytes (`os.urandom(12)`).
* `ciphertext || tag` is the AES-GCM output over the UTF-8 plaintext; the
  16-byte authentication tag is appended by `AESGCM.encrypt`.
* `version` is the keyring key version used to encrypt. When a caller passes
  an explicit 32-byte key, the version is `0`.
* `context`, when supplied, is encoded as UTF-8 and passed to AES-GCM as
  Associated Authenticated Data (AAD). Decryption must supply the same
  context.

`decrypt_data` (same module) reverses this. It rejects empty strings, values
without the `ENC:` prefix, malformed version/base64 fields, and blobs shorter
than 28 bytes (12-byte nonce plus 16-byte tag). It selects the key by version
from the keyring; if the tag check fails it reloads the keyring once and
retries (to recover from a stale in-memory copy held by another worker), and
otherwise raises `ValueError("Integrity check failed: ...")`. Authentication
failures never silently return plaintext.

### Message envelopes

Message content has its own formats, handled by
`src/utils/encryption/core/message_encryptor.py` and
`src/utils/encryption/channel_ratchet/`:

* `ENC:<version>:...` envelopes use the message keyring, with the message id
  bound into encryption (`decrypt_message(content, message_id)`).
* `ENC:3:<interval_id>:<base64(nonce || ciphertext || tag)>` is the v3 channel
  ratchet format (`WIRE_VERSION = 3` in `channel_ratchet/manager.py`). Its key
  is `HKDF(start_key, salt=interval_id, info=nonce || msg_id || context)` and
  its AAD is `b"ENC:3:" + interval_id`. Reading an `ENC:3:` envelope requires
  the `channel_ratchet_encryption` licence; an instance without it returns
  the sentinel `[unsupported encryption version]` rather than ciphertext.

`is_message_encrypted()` in `src/utils/encryption/__init__.py` is the helper
repositories use to decide whether a stored value is an envelope.

### Keyrings and blind indexes

Three keyring files under `~/.plexichat/data/` hold versioned data keys:
`system_keyring.json` (`PLEXICHAT_SYSTEM_KEY`), `message_keyring.json`
(`PLEXICHAT_MESSAGE_KEY`) and `file_keyring.json` (`PLEXICHAT_MEDIA_KEY`).
Keys are wrapped by a Key Encryption Key (KEK) resolved at runtime; see
[keyrings.md](keyrings.md) for the resolution order and rotation behavior.

Exact-lookup columns such as `auth_users.email_index` and
`auth_sessions.ip_index` are blind indexes: keyed hashes, not plaintext and
not reversible ciphertext. `BlindIndexMixin.blind_index(data, scope)` in
`src/utils/encryption/core/blind_index.py` computes:

```text
blake2b(data.strip().lower(), key=blake2b(root_key, key=scope, digest_size=32), digest_size=32).hexdigest()
```

The root key is derived deterministically from the KEK with
`blake2b(kek, key=b"plexichat:blind-index-root:v1", digest_size=32)` and is
persisted in the system keyring, so every worker computes the same index and
it survives KEK rotation. `legacy_fast_blind_index()` (xxhash seeded from the
KEK) remains only for verifying older access tokens that have not yet been
regenerated.

## Storage patterns

Encrypted values are stored in one of two ways.

**In-place envelope.** The column holds either plaintext or an `ENC:` value.
`msg_messages.content` is the main example: a row's `content` may be plain
text, a generic envelope, or an `ENC:3:` ratchet envelope. When it is an
envelope, `MessageRepository.row_to_model` decrypts it and a decryption
failure becomes the sentinel `[decryption failed]`. A legacy row instead
stores `[encrypted]` in `content` with ciphertext in
`msg_messages.content_encrypted`, which is decrypted from that mirror. The
`msg_messages.content_index` column is a blind index used for search.

**Encrypted mirror column.** Newer sensitive fields have a dedicated
`*_encrypted` TEXT column beside the older plaintext column. Read behavior is
decided per call site, not by one global rule:

* Some readers fall back to the legacy plaintext column so old rows remain
  readable. `app_interactions.data` is written with
  `encrypt_data(json.dumps(data), context=f"interaction:{id}")`; on read,
  `InteractionsHandler` first tries
  `decrypt_data(..., context=f"interaction:{id}")` and then falls back to
  `json.loads(raw_data)` for rows written before encryption.
* High-sensitivity fields deliberately do **not** fall back. `UserNotesService`
  (`src/core/auth/services/user_notes.py`) writes a content-free failure
  marker when encryption fails instead of persisting the note verbatim, and
  admin TOTP/OTP secrets are never read back from a plaintext column.

Do not assume a `*_encrypted` column always has a plaintext fallback; check
the reader for that field.

## Encrypted columns by module

The tables below list the encrypted (`*_encrypted`) columns declared in the
authoritative schema modules, plus blind-index (`*_index`) columns used to
look some of them up. An `*_index` column is a keyed hash, not plaintext.

### Authentication (`src/core/auth/schema.py`)

| Table | Encrypted columns | Lookup index |
| --- | --- | --- |
| `auth_users` | `display_name_encrypted`, `email_encrypted`, `totp_secret_encrypted`, `internal_notes_encrypted`, `reason_encrypted` | `email_index` (UNIQUE) |
| `auth_sessions` | `ip_encrypted`, `ua_encrypted` | `ip_index`, `ua_index` |
| `auth_bots` | `display_name_encrypted` | — |
| `auth_devices` | `name_encrypted`, `device_type_encrypted`, `fingerprint_encrypted` | — |
| `auth_known_ips` | `ip_encrypted` | `ip_index` |
| `auth_ip_blacklist` | `ip_encrypted`, `reason_encrypted` | `ip_index` (PRIMARY KEY) |
| `auth_user_notes` | `note_encrypted` | — |
| `auth_2fa_challenges` | `ip_encrypted`, `ua_encrypted` | `ip_index`, `ua_index` |
| `auth_external_accounts` | `external_id_encrypted` | `email_index` |
| `auth_api_access_tokens` | `token_encrypted`, `last_used_ip_encrypted`, `ua_encrypted` | `token_index` (UNIQUE), `last_used_ip_index`, `ua_index` |
| `auth_api_access_token_events` | `ip_encrypted`, `ua_encrypted` | `ip_index`, `ua_index` |
| `auth_audit_log` | `ip_encrypted`, `details_encrypted` | `ip_index` |
| `auth_passkeys` | `device_name_encrypted` | — |

### Messaging (`src/core/messaging/schema.py`)

| Table | Encrypted columns | Notes |
| --- | --- | --- |
| `msg_messages` | `content` (plain or `ENC:` envelope), `content_encrypted` | Legacy mirror for rows whose `content` is `[encrypted]` |
| `msg_edit_history` | `old_content_encrypted` | Previous content of an edit |
| `msg_attachments` | `url_encrypted` | Attachment storage URL |

### Servers (`src/core/servers/schema.py`)

| Table | Encrypted columns |
| --- | --- |
| `srv_servers` | `description_encrypted` |
| `srv_channels` | `topic_encrypted` |
| `srv_bans` | `reason_encrypted` |
| `srv_audit_log` | `changes_encrypted` |

### Other modules

| Schema file | Table and encrypted columns |
| --- | --- |
| `src/core/notifications/schema.py` | `notif_notifications.content_preview_encrypted` |
| `src/core/applications/schema.py` | `app_interactions.response_payload_encrypted`; `app_webhook_deliveries.request_body_encrypted`, `response_body_encrypted` (legacy plaintext `request_body`/`response_body` retained) |
| `src/core/polls/schema.py` | `poll_polls.question_encrypted`, `poll_options.text_encrypted` |
| `src/core/threads/schema.py` | `thread_threads.name_encrypted` |
| `src/core/stickers/schema.py` | `sticker_packs.description_encrypted` |
| `src/core/webhooks/schema.py` | `webhook_webhooks.signing_key_private_encrypted` |
| `src/core/admin/schema.py` | `admin_users.totp_secret_encrypted` |
| `src/core/plexijoin/schema.py` | `plexijoin_connections.shared_key_encrypted` |
| `src/core/automod/schema.py` | `automod_rules.reason_encrypted` |
| `src/core/chat_tracking/schema.py` | `push_tokens.token`, `push_tokens.p256dh`, `push_tokens.auth` (encrypted envelopes) |

`app_interactions.data` is also encrypted at write time (see
[Storage patterns](#storage-patterns)); rows written before that rollout stay
as plain JSON and are parsed with `json.loads` on read. The
`user_settings.value` column in `src/core/settings/schema.py` is **not**
encrypted: there is no `value_encrypted` column.

## Schema source of truth

DDL is defined in per-module `src/core/<module>/schema.py` files. Migration
`000_initial_schema.py` imports their `create_tables` functions to build a new
database. The numbered migration modules in `src/core/migrations/migrations/`
currently run from `000` through `021` (for example,
`004_id_identity_defaults.py` and `021_sum_operations_actor_bound_idempotency.py`);
there is no `040`/`041` migration pair.

Because `CREATE TABLE IF NOT EXISTS` does not add columns to an existing
table, modules that gained columns use guarded `ALTER TABLE ... ADD COLUMN`
statements in their `create_tables` path (for example `auth_devices.trusted`
in `src/core/auth/schema.py` and `srv_members.is_temporary` in
`src/core/servers/schema.py`). When adding an encrypted column, update the
module schema file and this page together.

## Using the primitives

Run from the repository root. Encryption and decryption must use the same
keyring (or at least load the same key version and context):

```python
from src.utils.encryption import encrypt_data, decrypt_data, blind_index

# Field encryption with optional AAD binding.
ciphertext = encrypt_data("alice@example.com", context="email")
assert ciphertext.startswith("ENC:")
assert decrypt_data(ciphertext, context="email") == "alice@example.com"

# Keyed, non-reversible lookup index; scope separates use cases.
email_lookup = blind_index("alice@example.com", scope="email")
assert email_lookup == blind_index(" Alice@Example.com ", scope="email")
assert email_lookup != blind_index("alice@example.com", scope="ip")
```

Passing the wrong `context` (or omitting it on decrypt) fails the GCM tag check
and raises `ValueError`; it does not return the plaintext.

## Related documentation

* [Keyrings and KEK management](keyrings.md)
* [Database configuration](deployment/configuration/config-database.md)
* [Default configuration reference](default-config.md)
* [Authentication API](api/authentication.md)
* [Messages API](api/messages.md)
