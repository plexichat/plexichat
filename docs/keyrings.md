# Keyrings and KEK management

Plexichat stores encryption keys at rest in three AES-256-GCM-encrypted JSON files under `~/.plexichat/data/`. Each file is wrapped by a **Key Encryption Key (KEK)** that is resolved at runtime from a dedicated environment variable, an HSM, a TPM, or — as a last resort — a machine-local file. The KEK itself is never written into a keyring. If a keyring cannot be decrypted, startup fails closed; the server never continues with an empty key set.

The implementation lives in `src/utils/encryption/core/keyring.py` (the `Keyring` class) and `src/utils/encryption/vault/` (the `HardwareVault` KEK resolver).

## Keyring files

| File | Dedicated KEK env var | Contents |
| --- | --- | --- |
| `system_keyring.json` | `PLEXICHAT_SYSTEM_KEY` | Data keys, the blind-index root key, and versioned password-pepper secrets |
| `message_keyring.json` | `PLEXICHAT_MESSAGE_KEY` | Data keys used for message encryption at rest |
| `file_keyring.json` | `PLEXICHAT_MEDIA_KEY` | Data keys used for media/attachment encryption at rest |

`Keyring._default_kek_env_var()` selects the KEK variable from the filename; any filename other than `message_keyring.json` or `file_keyring.json` uses the system KEK. Pass `kek_env_var=` to the `Keyring` constructor to override the mapping. `PLEXICHAT_SYSTEM_KEY` also acts as a recovery fallback for the two non-system keyrings (see [KEK migration and keyring recovery](#kek-migration-and-keyring-recovery)).

Startup can derive `PLEXICHAT_MEDIA_KEY` from a non-placeholder `media.signing_key` via SHA-256 when the media env var is unset, so `file_keyring.json` can be opened during early boot (`src/bootstrap/utilities.py`).

## On-disk format

Each keyring is a small JSON object containing only:

- `nonce`: Base64-encoded 12-byte AES-GCM nonce.
- `payload`: Base64-encoded AES-GCM ciphertext.

The decrypted payload is JSON with `current_version`, `current_key_source`, `rotated_at`, a `keys` map of version number to Base64 key, and — where present — `pepper_keys` and `blind_index_root_key`. All values are encrypted; no KEK is stored in the file.

Small key blobs (for example channel-ratchet `start_key` material) are wrapped with `Keyring.wrap()` into `ENC:{version}:{base64(nonce || ciphertext || tag)}`; `Keyring.unwrap()` reads the version from the envelope and selects the matching key.

## How the KEK is resolved

`HardwareVault.get_kek()` (`src/utils/encryption/vault/hardware_vault.py`) resolves one KEK for a `Keyring` in this order:

1. **Dedicated environment variable** — `PLEXICHAT_SYSTEM_KEY`, `PLEXICHAT_MESSAGE_KEY`, or `PLEXICHAT_MEDIA_KEY`. `decode_env_key()` in `src/utils/encryption/vault/env_keys.py` tries hex first, then Base64, and requires 32, 48, or 64 bytes. `validate_kek()` rejects weak, repeating, sequential, passphrase-like, low-entropy, or compressible material outside CI/selftest; 48- and 64-byte material is reduced to a 32-byte AES-256 KEK with HKDF-SHA256 (`plexichat:kek-material:v1` / `PLEXICHAT_KEK_AES256`). Generate real material rather than using the placeholders in `.env.example`:

   ```bash
   python -c "import os; print(os.urandom(32).hex())"  # 64 hex chars = 32 bytes
   ```

2. **HSM (PKCS#11)** when `encryption.hsm.enabled` is `true` and a token/library is available.
3. **TPM 2.0** when a TPM is available; `encryption.tpm.enabled` defaults to `true`.
4. **Machine-local fallback file** — `~/.plexichat/data/.machine_key` by default. When a dedicated env var is explicitly set, a per-keyring file is derived from its name instead (`PLEXICHAT_MESSAGE_KEY` → `.plexichat_message_key`, `PLEXICHAT_MEDIA_KEY` → `.plexichat_media_key`). The key is `os.urandom(32)`, written through a unique temporary file with mode `0600` and an atomic `os.replace()`, and loaded through a single `O_NOFOLLOW` descriptor checked with `fstat`/`fchmod`. Symlinks, non-regular files, and persistence failures are refused rather than falling back to an ephemeral key (`src/utils/encryption/vault/machine_key.py`). This source is intended for development and recovery only.

When a hardware-rooted policy is active, the system KEK environment value is ignored unless HSM or TPM is available, and the machine-local fallback is refused outright (`require_hardware_source("local")` in `src/utils/encryption/vault/config.py`).

Inspect the resolved source at runtime (from the repository root):

```python
from src.utils.encryption.vault import HardwareVault

vault = HardwareVault(kek_env_var="PLEXICHAT_MESSAGE_KEY")
print(vault.get_source())              # "env", "hsm", "tpm", or "local"
print(vault.is_using_secure_source())  # True for env, hsm, or tpm
print(vault.is_using_hardware_source())  # True for hsm or tpm
```

`get_source()`, `is_using_secure_source()`, and `is_using_hardware_source()` trigger KEK resolution, so they may create a machine-local key file when no other source is configured.

## Startup policy and source enforcement

`authentication.encryption.require_secure_source` defaults to `true`. `setup_utilities()` (`src/bootstrap/utilities.py`) calls `vault.is_using_secure_source()` and raises `RuntimeError` when the only source is the machine-local fallback. CI/selftest contexts and the explicit `PLEXICHAT_ALLOW_INSECURE_SECRETS=true` override bypass the check; neither is appropriate for a real deployment. Setting `require_secure_source: false` skips the check entirely and is intended only for development.

`authentication.encryption.hardware_root_of_trust` adds a stricter policy (`src/utils/encryption/vault/config.py`):

- `mode` defaults to `any_secure`. The values that actually enforce hardware are exactly `require`, `required`, `hardware`, `tpm`, and `hsm` (`HARDWARE_REQUIRED_MODES`).
- `require_hardware` defaults to `false`; when `true`, boot requires an HSM- or TPM-rooted KEK.
- `allow_env_fallback` is declared in the configuration defaults (`src/config_defaults_authentication.py`) but is **not** consulted by the vault policy code; enforcement comes from `mode` and `require_hardware`.

`authentication.encryption.kek_validation.enabled` also appears in the defaults, but KEK quality checks are performed unconditionally inside `validate_kek()`; the flag does not disable them.

See the [security guide](security.md) and the [configuration reference](configuration.md) for the broader hardening context.

## Key generation, rotation, and envelopes

When a keyring has no keys, `Keyring.get_key()` generates an AES-256 key, stores it as version 1, records `current_key_source = "generated"`, and sets `rotated_at` to the current time. `Keyring.rotate()` refreshes the record under the lock, adds version `current_version + 1`, makes it current, and retains every older version so data written under old keys stays readable:

```python
from pathlib import Path
from src.utils.encryption.core.keyring import Keyring

keyring = Keyring(Path.home() / ".plexichat" / "data" / "message_keyring.json")
new_version = keyring.rotate()
print(f"Rotated to version {new_version}")
```

Routine rotation is driven by `encryption.key_rotation_days` (default `180`): `RotationMixin.rotate_keys()` rotates once that interval has elapsed. To rotate immediately:

```python
from src.utils.encryption import rotate_keys

rotated = rotate_keys(force=True)  # returns True when a rotation happened
```

The blind-index root key is derived deterministically with BLAKE2b over the KEK (`plexichat:blind-index-root:v1`) and persisted in the keyring, so every manager instance agrees on it and it survives keyring reloads and rotation.

Rotation and writes are serialized by a thread lock plus a cooperative file lock on the sibling `<stem>.lock` file (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows). The lock file is opened in binary append mode and acquired with a 20 ms retry up to 30 seconds; a wedged peer raises `TimeoutError`. Writes go to a unique `mkstemp` file in the same directory, are chmodded to `0600`, and are installed with `os.replace()` (`src/utils/encryption/core/keyring.py`, `src/utils/encryption/core/file_lock.py`).

## Password peppers

The default password pepper is a 32-byte secret generated once with `secrets.token_bytes()` and stored in `system_keyring.json` under `pepper_keys`, encrypted by the system KEK. It is applied as `HMAC-SHA256(pepper, password)` before Argon2id and is never stored next to the hash; the envelope is `$plexichat$pepper-v1$pid=<id>$<argon2-phc>` (`src/utils/encryption/pepper.py`).

`encryption.password_pepper` defaults to `enabled: true`, `current_id: v1`, and `peppers: {"v1": {"source": "keyring"}}`. Supported sources are `keyring` (default), `hsm` (HMAC inside the token with a non-extractable key), `env`, `file`, and `kek-derived`. To rotate a pepper, add a new id to `peppers`, point `current_id` at it, and keep the old id listed so existing hashes still verify; a successful login with a stale pepper is transparently rehashed. For HSM peppers the PIN is resolved as `pin_env` → `pin_file` → `pin` (with `${VAR}` expansion); a literal PIN logs a warning once.

## KEK migration and keyring recovery

Changing or splitting a KEK requires re-encrypting the keyring under the new KEK. Use the `migrate-kek` subcommand (delegating to `src/utils/encryption/kek_migration/`):

```bash
# Validate every keyring against its configured KEK
python main.py migrate-kek --kek-validate --kek-all

# Split the message keyring from a shared system KEK onto its dedicated KEK
python main.py migrate-kek --kek-keyring message_keyring.json \
  --kek-old-env PLEXICHAT_SYSTEM_KEY --kek-new-env PLEXICHAT_MESSAGE_KEY

# Re-encrypt every keyring under one new KEK
python main.py migrate-kek --kek-all --kek-new-env PLEXICHAT_NEW_KEK

# Dry run, then roll back if needed
python main.py migrate-kek --kek-keyring message_keyring.json \
  --kek-old-env PLEXICHAT_SYSTEM_KEY --kek-new-env PLEXICHAT_MESSAGE_KEY --kek-dry-run
python main.py migrate-kek --kek-rollback --kek-keyring message_keyring.json
```

The equivalent module CLI is `python -m src.utils.encryption.kek_migration` with `--keyring`, `--old-kek-env`, `--new-kek-env`, `--all`, `--validate`, `--rollback`, `--force`, and `--dry-run`. The migration tool's `decode_env_key()` accepts a **32-byte** key (64 hex characters or Base64 decoding to exactly 32 bytes); unlike the runtime resolver it does not normalize 48/64-byte material.

Keyring arguments must be plain filenames inside `~/.plexichat/data`; absolute paths, directory components, and symlinks escaping that directory are rejected. A migration validates with the old KEK, writes a timestamped backup, re-encrypts with a fresh nonce under the new KEK, atomically replaces the file, post-validates, and removes the backup on success. Validation-only mode skips keyrings whose KEK env var is unset. The full module contract is in the [KEK migration module README](../src/utils/encryption/kek_migration/README.md).

There is also an automatic forward migration: if a non-system keyring decrypts only via the `PLEXICHAT_SYSTEM_KEY` fallback, `Keyring` attempts to rewrap it under its dedicated KEK on load and on save. If that dedicated KEK is unavailable, reads continue from decrypted memory but writes are refused (`needs_kek_migration` is `True`, and a `KeyringMigrationError` explains why). On-disk state is left unchanged for recovery.

Safe migration sequence:

1. Back up the keyring files, then run the dry run.
2. Validate that the old and new KEKs each decode to accepted key material.
3. Re-encrypt with the migration command.
4. Re-run `python main.py migrate-kek --kek-validate --kek-all`.
5. Restart and confirm the keyrings load without errors. If validation fails, restore the backup before retrying.

## Backup and restore

The `backup` service in `docker/docker-compose.yml` takes scheduled restic snapshots (`BACKUP_SCHEDULE`, default `0 2 * * *`) of the mounted Plexichat home volume (`/plexichat-home`), so keyrings and `.machine_key` are captured. KEKs supplied as environment variables are **not** in a snapshot and must be stored separately in a secrets manager or password manager.

```bash
# Trigger an immediate snapshot and list existing ones
docker compose exec backup /scripts/backup.sh run
docker compose exec backup /scripts/backup.sh list

# Restore the Plexichat home directory from the latest snapshot
docker compose exec backup /scripts/backup.sh restore latest /tmp/restore \
  --include /plexichat-home
```

To recover from a KEK mismatch or corrupted keyring:

1. Stop the service.
2. Restore the keyring files (and `.machine_key` if relevant) to `~/.plexichat/data/`.
3. Confirm the expected `PLEXICHAT_*_KEY` values on the host.
4. Run `python main.py migrate-kek --kek-validate --kek-all`.
5. Restart only after validation succeeds.

Full restore-on-a-fresh-host steps are in the [disaster recovery guide](deployment/disaster-recovery.md); hardening options are in the [hardened deployment guide](deployment/hardened.md) and the [admin security guide](admin/security.md).

## Failure behavior and logging

When a keyring cannot be decrypted, `Keyring._load_from_disk()` logs a critical message naming the expected keyring paths, invalidates only a bounded set of KEK-sensitive cache namespaces (never the whole shared Valkey keyspace), clears its in-memory keys, and raises `KeyringDecryptionError`. Common causes are a changed or missing KEK, a keyring rotated on another host, or a rollback that did not restore the matching keyring files. Logged diagnostics identify the KEK variable name or keyring path, never the key value.

## Configuration reference

| Key | Default | Description |
| --- | --- | --- |
| `encryption.key_rotation_days` | `180` | Interval in days for routine data-key rotation. |
| `encryption.password_pepper.enabled` | `true` | Enable the server-side password pepper. |
| `encryption.password_pepper.current_id` | `v1` | Pepper id used for new password hashes. |
| `encryption.hsm.enabled` | `false` | Enable PKCS#11 HSM support. |
| `encryption.hsm.library_path` | `/usr/lib/softhsm/libsofthsm2.so` | PKCS#11 library path. |
| `encryption.hsm.slot_id` | `0` | HSM slot id. |
| `encryption.hsm.key_label` | `plexichat_kek` | Label of the KEK object in the HSM. |
| `encryption.hsm.pin_env` | `PLEXICHAT_HSM_PIN` | Env var holding the HSM PIN (preferred over a literal `pin`). |
| `encryption.tpm.enabled` | `true` | Allow TPM 2.0 as a KEK source. |
| `encryption.tpm.label` | `PLEXICHAT_KEK_V2` | TPM KDF label; change it to rotate a TPM-derived KEK. |
| `encryption.tpm.salt` | `plexichat:tpm-kek:v2` | TPM KDF salt. |
| `authentication.encryption.require_secure_source` | `true` | Refuse to start on a machine-local KEK. |
| `authentication.encryption.hardware_root_of_trust.mode` | `any_secure` | Set to `require`, `required`, `hardware`, `tpm`, or `hsm` to require hardware. |
| `authentication.encryption.hardware_root_of_trust.require_hardware` | `false` | Require an HSM/TPM-rooted KEK. |
| `authentication.encryption.hardware_root_of_trust.allow_env_fallback` | `true` | Declared default; not consulted by the vault policy code. |
| `authentication.encryption.kek_validation.enabled` | `true` | Declared default; `validate_kek()` always performs quality checks. |

## Related documentation

- [Security overview](security.md)
- [Configuration reference](configuration.md)
- [CLI overview](cli/overview.md)
- [Getting started](getting-started.md)
