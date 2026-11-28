# Database reference

Plexichat keeps relational state in SQLite, with PostgreSQL supported through
the database dialect layer. Each feature module declares its tables in a
`SCHEMA_SQLITE` string, and its `create_tables()` helper executes those
statements (converting types for PostgreSQL with `db.convert_schema()` where
needed). The `CREATE TABLE` statements in the schema modules are the source of
truth for column names and types; this page is a reader's guide to the
sensitive, encrypted columns and to the primitives that protect them.

> Older revisions of this page described a set of "migration 040/041 mirrors".
> That text was stale. The migration set present in this tree is `000` through
> `015`, and every encrypted column listed below is defined directly in its
> module's canonical `SCHEMA_SQLITE`, not added by a numbered migration.

## At-rest encryption model

### Primitive and value envelope

Sensitive values are encrypted with **AES-256-GCM**. The low-level primitive is
`CryptoMixin.encrypt_data()` / `CryptoMixin.decrypt_data()` in
`src/utils/encryption/core/crypto.py`; it is composed with the password,
blind-index and key-rotation mixins into `EncryptionManager` in
`src/utils/encryption/core/manager.py`. Message bodies use
`MessageEncryptor` (`src/utils/encryption/core/message_encryptor.py`) with the
same envelope shape but a dedicated message keyring.

Both producers emit the canonical envelope:

```
ENC:<version>:<base64( nonce || ciphertext || tag )>
```

The nonce is 12 bytes; `<version>` is the integer key version used to encrypt
the value. `decrypt_data()` rejects values that do not start with `ENC:`,
parses the version, resolves that version's key from the keyring, and fails
closed with an integrity error if the GCM tag check fails. An optional
`context` string is passed as AES-GCM *additional authenticated data* (AAD),
so a value can only be decrypted with the same context used at write time.

Legacy and specialised envelopes still occur and readers tolerate them:

* some columns (for example stored push credentials and TOTP secrets) still
  hold `ENC:v1:` values written by older releases;
* channel messages protected by the optional ratchet use
  `ENC:3:<interval_id>:<base64(nonce || ciphertext)>`; the message reader
  resolves the interval before decrypting;
* the message reader treats any value that does not start with `ENC:` as
  plaintext (legacy rows written before the encryption rollout).

### Keys and keyrings

Data keys are versioned and stored in JSON keyrings under `~/.plexichat/data/`.
Each keyring's contents are encrypted at rest with a Key Encryption Key (KEK)
that is resolved at runtime and never written into the file. The default
mapping is:

| Keyring file | KEK environment variable | Used for |
|--------------|--------------------------|----------|
| `system_keyring.json` | `PLEXICHAT_SYSTEM_KEY` | general data encryption, blind-index root key, password peppers |
| `message_keyring.json` | `PLEXICHAT_MESSAGE_KEY` | message bodies at rest |
| `file_keyring.json` | `PLEXICHAT_MEDIA_KEY` | media/attachment bytes |

`Keyring` (`src/utils/encryption/core/keyring.py`) supports key rotation: a new
key becomes current while older versions are retained so existing ciphertext
stays readable. The KEK may come from a dedicated environment variable, an HSM
(PKCS#11), a TPM 2.0 device, or a machine-local fallback. Where a KEK cannot
decrypt its keyring, Plexichat fails closed rather than substituting a
different key. See [Keyrings and KEK management](keyrings.md) for key
resolution order, rotation and recovery.

### Blind indexes for lookups

Encrypted values cannot be matched with SQL equality. Columns that need
lookups carry a companion blind-index column (`email_index`, `ip_index`,
`ua_index`, `token_index`, `content_index`, ...). `BlindIndexMixin.blind_index()`
in `src/utils/encryption/core/blind_index.py` builds these as keyed BLAKE2b
hashes: a dedicated root key (derived deterministically from the KEK and
persisted in the keyring) is mixed with a caller-supplied `scope` to derive a
per-scope index key, and the input is lowercased and trimmed before hashing.
The result is a hex digest; no plaintext is stored in the index column.

For message search, `msg_messages.content_index` only supports exact equality
on the whole value. The `msg_message_tokens` table therefore stores one keyed
`token_index` per whitespace-delimited word of the plaintext, recorded at
send/edit time, so server-side word search keeps working even when `content`
holds an `ENC:` envelope.

### A short example

The public helpers are exported from `src.utils.encryption`:

```python
from src.utils.encryption import blind_index, decrypt_data, encrypt_data

value = "a@example.test"
stored = encrypt_data(value, context="user:email")   # -> ENC:<version>:<base64...>
assert decrypt_data(stored, context="user:email") == value
assert blind_index(value, scope="user:email") == blind_index("  A@EXAMPLE.TEST ", "user:email")
```

Passing a different `context` (or omitting it) to `decrypt_data()` fails the
integrity check; the blind index is stable across case and surrounding
whitespace so lookups can normalise input the same way the writer did.

## Encrypted columns by module

The table below lists every column whose schema definition uses the
`*_encrypted` naming convention in the committed DDL, plus `msg_messages.content`
and `app_interactions.data`, which store the envelope directly. "Index" names
a blind-index companion column where one exists.

| Module / source | Table | Sensitive column(s) | Index / notes |
|-----------------|-------|---------------------|---------------|
| `src/core/auth/schema.py` | `auth_users` | `email_encrypted`, `totp_secret_encrypted`, `display_name_encrypted`, `internal_notes_encrypted`, `reason_encrypted` | `email_index` for email lookup |
| `src/core/auth/schema.py` | `auth_sessions` | `ip_encrypted`, `ua_encrypted` | `ip_index`, `ua_index` |
| `src/core/auth/schema.py` | `auth_bots` | `display_name_encrypted` | — |
| `src/core/auth/schema.py` | `auth_devices` | `name_encrypted`, `device_type_encrypted`, `fingerprint_encrypted` | canonical schema columns |
| `src/core/auth/schema.py` | `auth_known_ips` | `ip_encrypted` | `ip_index` |
| `src/core/auth/schema.py` | `auth_ip_blacklist` | `ip_encrypted`, `reason_encrypted` | `ip_index` |
| `src/core/auth/schema.py` | `auth_user_notes` | `note_encrypted` | private note about another user |
| `src/core/auth/schema.py` | `auth_2fa_challenges` | `ip_encrypted`, `ua_encrypted` | `ip_index`, `ua_index` |
| `src/core/auth/schema.py` | `auth_external_accounts` | `external_id_encrypted` | `email_index` |
| `src/core/auth/schema.py` | `auth_api_access_tokens` | `token_encrypted`, `last_used_ip_encrypted`, `ua_encrypted` | `token_index`, `last_used_ip_index`, `ua_index` |
| `src/core/auth/schema.py` | `auth_api_access_token_events` | `ip_encrypted`, `ua_encrypted` | `ip_index`, `ua_index` |
| `src/core/auth/schema.py` | `auth_audit_log` | `details_encrypted`, `ip_encrypted` | `ip_index` |
| `src/core/auth/schema.py` | `auth_passkeys` | `device_name_encrypted` | — |
| `src/core/admin/schema.py` | `admin_users` | `totp_secret_encrypted` | admin TOTP secret |
| `src/core/messaging/schema.py` | `msg_messages` | `content` (plain text or `ENC:` envelope) | `content_encrypted` is a legacy optional mirror; prefer `content`. `content_index` is the whole-value blind index |
| `src/core/messaging/schema.py` | `msg_message_tokens` | `token_index` (keyed hash, no plaintext) | per-word search index |
| `src/core/messaging/schema.py` | `msg_attachments` | `url_encrypted` | storage URL |
| `src/core/messaging/schema.py` | `msg_edit_history` | `old_content_encrypted` | previous content for an edit |
| `src/core/servers/schema.py` | `srv_servers` | `description_encrypted` | server description |
| `src/core/servers/schema.py` | `srv_channels` | `topic_encrypted` | channel topic |
| `src/core/servers/schema.py` | `srv_bans` | `reason_encrypted` | ban reason |
| `src/core/servers/schema.py` | `srv_audit_log` | `changes_encrypted` | change payload |
| `src/core/notifications/schema.py` | `notif_notifications` | `content_preview_encrypted` | push preview text |
| `src/core/stickers/schema.py` | `sticker_packs` | `description_encrypted` | pack description |
| `src/core/threads/schema.py` | `thread_threads` | `name_encrypted` | thread name |
| `src/core/polls/schema.py` | `poll_polls` | `question_encrypted` | poll question |
| `src/core/polls/schema.py` | `poll_options` | `text_encrypted` | poll option text |
| `src/core/automod/schema.py` | `automod_rules` | `reason_encrypted` | rule reason |
| `src/core/applications/schema.py` | `app_interactions` | `data`, `response_payload_encrypted` | `data` is encrypted with `encrypt_data()` at write time; see below |
| `src/core/applications/schema.py` | `app_webhook_deliveries` | `request_body_encrypted`, `response_body_encrypted` | plaintext `request_body` / `response_body` are legacy mirrors |
| `src/core/plexijoin/schema.py` | `plexijoin_connections` | `shared_key_encrypted` | shared secret for a federation connection |
| `src/core/webhooks/schema.py` | `webhook_webhooks` | `signing_key_private_encrypted` | private signing key |

## Legacy plaintext mirrors

Several tables carry both a legacy plaintext column and an encrypted one. The
comment on `app_webhook_deliveries` in
`src/core/applications/schema.py` states the policy explicitly: the plaintext
`request_body` / `response_body` columns are kept for backward-compatible
reads and new writes go to `request_body_encrypted` / `response_body_encrypted`.
`msg_messages.content` is the analogous canonical column for message bodies;
`content_encrypted` is a legacy optional mirror and readers prefer `content`.
Do not introduce new writers for the plaintext mirrors.

## Interaction payloads

`app_interactions.data` is encrypted in
`src/core/applications/interactions/handler.py`. The handler validates and
bounds the attacker-influenced payload, serialises it with `json.dumps()`, and
calls `encrypt_data(plaintext, context=f"interaction:{interaction_id}")` before
storing it. Encryption failures are fail-closed: the write is aborted rather
than persisting plaintext. On read, the handler tries
`decrypt_data(raw_data, context=f"interaction:{row['id']}")` and
`json.loads()` on the result; if that fails it falls back to `json.loads()` on
the raw value for rows written before the encryption rollout.

## Schema source of truth

The authoritative DDL lives in these modules (all paths relative to the
repository root):

* `src/core/auth/schema.py`
* `src/core/admin/schema.py`
* `src/core/messaging/schema.py`
* `src/core/servers/schema.py`
* `src/core/notifications/schema.py`
* `src/core/stickers/schema.py`
* `src/core/threads/schema.py`
* `src/core/polls/schema.py`
* `src/core/automod/schema.py`
* `src/core/applications/schema.py`
* `src/core/plexijoin/schema.py`
* `src/core/webhooks/schema.py`

`.md` files under `src/utils/encryption/` document the keyring and primitive
layers (`src/utils/encryption/core/README.md`,
`src/utils/encryption/kek_migration/README.md`). Migrations whose numbered
files exist are under `src/core/migrations/migrations/` (`000`–`015`); they are
for upgrading existing databases, not for defining the current encrypted
columns. A few modules add columns lazily for databases created before a
column existed (for example `ensure_trusted_devices_columns()` in
`src/core/auth/schema.py`), which is the supported pattern for additive
changes.

When adding an encrypted column, add it to the owning module's
`SCHEMA_SQLITE`, provide a blind-index companion if the value must be looked
up, update this table, and add the migration or `ensure_*` helper needed for
existing databases.

## Related documentation

* [Keyrings and KEK management](keyrings.md)
* [Security guide](security.md)
* [Default configuration reference](default-config.md)
* [Configuration reference](configuration.md)
* [Database configuration](deployment/configuration/config-database.md)
* [Documentation index](index.md)
