# Keyrings and KEK management

Plexichat encrypts sensitive data at rest in three JSON keyring files under `~/.plexichat/data/`. Each file contains only AES-256-GCM ciphertext: the Key Encryption Key (KEK) that wraps its contents is resolved at runtime and is never written into the keyring. If the KEK cannot decrypt a keyring, Plexichat fails closed instead of falling back to a different key.

## What is stored

| File | Default KEK env var | Contents |
| --- | --- | --- |
| `system_keyring.json` | `PLEXICHAT_SYSTEM_KEY` | Data keys, the blind-index root key, and versioned password peppers |
| `message_keyring.json` | `PLEXICHAT_MESSAGE_KEY` | Data keys used for message encryption at rest |
| `file_keyring.json` | `PLEXICHAT_MEDIA_KEY` | Data keys used for media/attachment encryption at rest |

The filename-to-env-var mapping is `Keyring._default_kek_env_var()` in `src/utils/encryption/core/keyring.py`; any filename other than the message or file keyring uses the system KEK. You can override it per `Keyring` instance with the `kek_env_var` argument.

The on-disk format is a small JSON object with a base64-encoded 12-byte `nonce` and a base64-encoded AES-GCM `payload`. The decrypted payload holds `current_version`, `rotated_at`, `current_key_source`, a `keys` map of version to base64 key, and (where present) `pepper_keys` and `blind_index_root_key`. Only key material is encrypted this way; the KEK itself is not part of the file.

## How the KEK is resolved

`HardwareVault.get_kek()` in `src/utils/encryption/vault/hardware_vault.py` resolves the KEK for a keyring in this order:

1. **Dedicated environment variable** (`PLEXICHAT_SYSTEM_KEY`, `PLEXICHAT_MESSAGE_KEY`, or `PLEXICHAT_MEDIA_KEY`). Values are decoded as hex first, then Base64 (`src/utils/encryption/vault/env_keys.py`), and must decode to 32, 48, or 64 bytes. 48- and 64-byte material is reduced to a 32-byte AES-256 KEK with HKDF-SHA256. Weak, patterned, passphrase-like, or compressible keys are rejected outside CI/selftest (`src/utils/encryption/kek_validation.py`). Replace the placeholder values in `.env.example` with real random key material, for example:

   ```bash
   python -c "import os; print(os.urandom(32).hex())"  # 64 hex chars = 32 bytes
   ```

2. **HSM (PKCS#11)** when `encryption.hsm.enabled` is `true` and a token/library is available.
3. **TPM 2.0** when a TPM is available (`encryption.tpm.enabled` defaults to `true`).
4. **Machine-local fallback file** `~/.plexichat/data/.machine_key`. When a dedicated env var is explicitly set, the corresponding per-keyring file is used instead (`.message_key` for `PLEXICHAT_MESSAGE_KEY`, `.media_key` for `PLEXICHAT_MEDIA_KEY`). The key is generated with `os.urandom(32)`, written atomically with mode `0600`, and guarded against symlink swaps; if it cannot be persisted, startup fails rather than generating an ephemeral key (`src/utils/encryption/vault/machine_key.py`).

The machine-local fallback is intended for development and recovery. In production, use a dedicated env var or a hardware-backed KEK.

You can inspect the resolved source at runtime (run from the repository root):

```python
from src.utils.encryption.vault import HardwareVault

vault = HardwareVault(kek_env_var="PLEXICHAT_MESSAGE_KEY")
print(vault.get_source())              # "env", "hsm", "tpm", or "local"
print(vault.is_using_secure_source())  # True for env, hsm, or tpm
print(vault.is_using_hardware_source())  # True for hsm or tpm
```

`get_source()` triggers KEK resolution, so it may create a machine-local key file if no other source is configured.

## Startup policy and source enforcement

`authentication.encryption.require_secure_source` defaults to `true` (`src/config_defaults_authentication.py`). During startup, `setup_utilities()` in `src/bootstrap/utilities.py` calls `vault.is_using_secure_source()` and raises `RuntimeError` in production if the only source is the machine-local fallback. CI/selftest runs and the explicit `PLEXICHAT_ALLOW_INSECURE_SECRETS=true` override bypass this check; neither is appropriate for a real deployment.

`authentication.encryption.hardware_root_of_trust` adds an optional stricter policy:

* `mode` defaults to `any_secure`; `require`, `required`, `hardware`, `tpm`, and `hsm` require a hardware-rooted KEK.
* `require_hardware` defaults to `false`; when `true`, only HSM/TPM satisfy the policy.
* `allow_env_fallback` defaults to `true` and controls env-sourced KEKs under a hardware policy.

When a hardware policy is in force, the vault refuses the machine-local fallback (`require_hardware_source("local")` in `src/utils/encryption/vault/config.py`) and, for the system KEK, ignores an env value unless HSM/TPM is available.

## Key generation, rotation, and envelopes

When a keyring is empty, `Keyring.get_key()` generates an AES-256 data key, stores it as version 1, and records `current_key_source = "generated"` plus the current timestamp. `Keyring.rotate()` generates a new 256-bit key, makes it current, and keeps every earlier version so data encrypted under old versions remains readable:

```python
from pathlib import Path
from src.utils.encryption.core.keyring import Keyring

keyring = Keyring(Path.home() / ".plexichat" / "data" / "message_keyring.json")
new_version = keyring.rotate()
print(f"Rotated to version {new_version}")
```

Routine rotation is driven by `encryption.key_rotation_days` (default `180`); `RotationMixin.rotate_keys()` in `src/utils/encryption/core/rotation.py` rotates once the interval has elapsed. To rotate immediately:

```python
from src.utils.encryption import rotate_keys

rotate_keys(force=True)
```

`Keyring.wrap()` / `Keyring.unwrap()` store small key blobs in the `ENC:{version}:{base64(nonce||ciphertext||tag)}` envelope; `unwrap()` resolves the key version recorded in the value.

Rotation and writes are serialized with a thread lock plus a cross-platform file lock on the sibling `<keyring-name>.lock` file (`fcntl.flock` on POSIX, `msvcrt` on Windows). The lock file is opened in binary append mode and acquired with a bounded 30-second retry (`src/utils/encryption/core/keyring.py`, `src/utils/encryption/core/file_lock.py`). Writes go to a unique temporary file in the same directory, are chmodded to `0600`, and are moved into place with `os.replace()`.

## Password peppers

The default password pepper is a 32-byte secret generated once with a CSPRNG and stored in `system_keyring.json` under `pepper_keys`, encrypted at rest by the system KEK. It is applied as `HMAC-SHA256(pepper, password)` before Argon2id and is never stored next to the hash; the hash envelope is `$plexichat$pepper-v1$pid=<id>$<argon2-phc>` (`src/utils/encryption/pepper.py`).

`encryption.password_pepper` defaults to `enabled: true`, `current_id: v1`, and `peppers: {"v1": {"source": "keyring"}}`. Available sources are `keyring` (default), `hsm` (the HMAC runs inside the token with a non-extractable key), `env`, `file`, and `kek-derived`. To rotate a pepper, add a new id to `peppers`, set `current_id` to it, and keep the old id listed so existing hashes still verify; a successful login with a stale pepper is transparently rehashed. For HSM peppers, the PIN is resolved from `pin_env`, then `pin_file`, then `pin` (with `${VAR}` expansion); a literal PIN logs a warning. See the [security guide](security.md) and [configuration reference](configuration.md).

## KEK migration and keyring recovery

Changing or splitting a KEK requires re-encrypting the keyring under the new KEK. Use the built-in `migrate-kek` subcommand (delegates to `src/utils/encryption/kek_migration/`):

```bash
# Validate all keyrings against their configured KEKs
python main.py migrate-kek --kek-validate --kek-all

# Split the message keyring from a shared system KEK to its dedicated KEK
python main.py migrate-kek --kek-keyring message_keyring.json \
  --kek-old-env PLEXICHAT_SYSTEM_KEY --kek-new-env PLEXICHAT_MESSAGE_KEY

# Re-encrypt every keyring under one new KEK
python main.py migrate-kek --kek-all --kek-new-env PLEXICHAT_NEW_KEK

# Check a migration without writing; roll back if needed
python main.py migrate-kek --kek-keyring message_keyring.json \
  --kek-old-env PLEXICHAT_SYSTEM_KEY --kek-new-env PLEXICHAT_MESSAGE_KEY --kek-dry-run
python main.py migrate-kek --kek-rollback --kek-keyring message_keyring.json
```

The equivalent module CLI is `python -m src.utils.encryption.kek_migration` with `--keyring`, `--old-kek-env`, `--new-kek-env`, `--all`, `--validate`, `--rollback`, `--force`, and `--dry-run`. Keyring arguments must be plain filenames inside `~/.plexichat/data`; paths and symlinks escaping that directory are rejected. A migration validates with the old KEK, writes a timestamped backup, re-encrypts with a fresh nonce under the new KEK, atomically replaces the file, post-validates, and removes the backup on success. Validation-only mode skips keyrings whose KEK env var is unset. See the [KEK migration module](../src/utils/encryption/kek_migration/README.md).

There is also an automatic forward migration: if a non-system keyring decrypts only with the `PLEXICHAT_SYSTEM_KEY` fallback, `Keyring` tries to rewrap it under its dedicated KEK on load and on save. If that dedicated KEK is unavailable, reads continue from decrypted memory but writes are refused until migration succeeds (`needs_kek_migration`). This keeps the fallback window explicit instead of silently persisting under an ambiguous key.

Safe migration sequence:

1. Back up the keyring files (see below), then run `--kek-dry-run`.
2. Validate the old and new KEKs and confirm both decode to 32/48/64 bytes.
3. Re-encrypt with the migration command.
4. Run `python main.py migrate-kek --kek-validate --kek-all`.
5. Restart the application and confirm the keyrings load without errors. If validation fails, restore the backup before retrying.

## Backup and restore

The `backup` container takes a scheduled restic snapshot (`BACKUP_SCHEDULE`, default `0 2 * * *`) that includes the `~/.plexichat` volume, so keyrings and `.machine_key` are captured. KEKs supplied as environment variables are **not** in the snapshot and must be stored separately in a secrets manager or password manager.

```bash
# Trigger an immediate snapshot and list existing ones
docker exec plexichat-backup-1 /scripts/backup.sh run
docker exec plexichat-backup-1 /scripts/backup.sh list

# Restore the plexichat home directory from the latest snapshot
docker exec plexichat-backup-1 /scripts/backup.sh restore latest /tmp/restore \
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

When a keyring cannot be decrypted, `Keyring` logs a critical message naming the expected file paths, invalidates the application cache, clears its in-memory keys, and raises `KeyringDecryptionError`. The server does not continue with empty keys. Common causes are a changed or missing KEK, a keyring rotated on another host, or a rollback that did not restore the matching keyring files. Logged diagnostics identify the KEK variable name or keyring path, never the key value.

## Configuration reference

| Key | Default | Description |
| --- | --- | --- |
| `encryption.key_rotation_days` | `180` | Interval for routine data-key rotation. |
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
| `authentication.encryption.require_secure_source` | `true` | Refuse to start in production on a machine-local KEK. |
| `authentication.encryption.hardware_root_of_trust.mode` | `any_secure` | Set to a hardware mode to require HSM/TPM. |
| `authentication.encryption.hardware_root_of_trust.require_hardware` | `false` | Require a hardware-rooted KEK. |
| `authentication.encryption.kek_validation.enabled` | `true` | Reject weak KEK material (7.0 bits/byte target). |
