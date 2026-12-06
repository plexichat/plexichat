# Secret references and secret managers

Plexichat keeps credentials out of `config.yaml` and `.env` by resolving
`secretref:` values through a pluggable secret layer at config-load time. This
complements the existing `${VAR}` interpolation: `${VAR}` reads a process
environment variable, while `secretref:` can read from env, a file, the keyring,
or an external secret manager (Vault, AWS, GCP, Azure, Kubernetes).

## Reference syntax

```yaml
database:
  postgres:
    password: secretref:<backend>:<reference>[#<key>]
```

The `#<key>` fragment selects a field from a JSON secret (AWS/GCP/Vault) or a
specific key from a Kubernetes Secret. It is optional.

Resolution happens inside the config loader (`ConfigLoader._resolve_config`), so a
`secretref:` works anywhere a string value is accepted, and the resolved value is
type-coerced against the default's type just like an interpolated value.

## Backends

| Backend | Reference example | Requirements |
|---|---|---|
| `env` | `secretref:env:POSTGRES_PASSWORD` | none |
| `file` | `secretref:file:/run/secrets/db_password` | none (trailing newline stripped) |
| `keyring` | `secretref:keyring:system` | the encryption vault (returns the active KEK, Base64) |
| `vault` | `secretref:vault:kv/data/plexichat#password` | `hvac`, `VAULT_ADDR`, `VAULT_TOKEN` |
| `aws` | `secretref:aws:prod/plexichat/db#password` | `boto3`, AWS credentials |
| `gcp` | `secretref:gcp:projects/…/secrets/db/versions/latest#password` | `google-cloud-secret-manager`, ADC |
| `azure` | `secretref:azure:myvault/db-password` | `azure-keyvault-secrets`, `azure-identity`, `AZURE_KEYVAULT_URL` |
| `k8s` | `secretref:k8s:prod/db-secret#password` | `kubernetes`, in-cluster or kubeconfig |

Remote backends cache resolved values for a short TTL (30 s) so a burst of reads
does not hammer the manager. `env` and `file` are re-read every time, so a
projected/rotated file is picked up without a restart.

Custom backends can be registered in-process:

```python
import utils.secretrefs as secretrefs
secretrefs.register_backend("mybackend", lambda: MyProvider())
```

## KMS-backed KEK

The root Key Encryption Key can also come from a secret manager instead of
`.env`. This is not hardware-rooted, so it is only used when
`authentication.encryption.require_hardware` is false:

```yaml
encryption:
  kms:
    enabled: true
    key_ref: secretref:aws:prod/plexichat/kek#material
```

The referenced value must be 32–64 bytes of key material (hex or Base64), the
same contract as `PLEXICHAT_SYSTEM_KEY`.

## Literal-secret guard

At startup the loader scans the merged config for secret-shaped keys
(`*.password`, `*_secret_key`, `*_token`, `pin`, …) holding high-entropy literal
values. In production this fails closed; in development it warns. Keys the server
generates itself (`media.signing_key`,
`applications.webhook_signature_secret`, `telemetry.client_hash_salt`) are
allowlisted. To move a flagged value to a secret manager, replace the literal with
a `secretref:` or `${VAR}`.

## Kubernetes: External Secrets / CSI (recommended, zero app change)

The lowest-friction path on Kubernetes needs no application code: use the
[External Secrets Operator](https://external-secrets.io/) or the
[Secrets Store CSI driver](https://secrets-store-csi-driver.sigs.k8s.io/) to sync
Vault/AWS/GCP/Azure secrets into a Kubernetes Secret or a mounted file, then point
the app at it:

* **CSI file mount** → `password: secretref:file:/mnt/secrets/db_password`
* **ESO → K8s Secret** → `password: secretref:k8s:prod/db-secret#password`
* or keep the existing `${VAR}` path by projecting the secret as an env var.

This preserves the least-privilege posture (the perimeter `client` still receives
no `env_file`).

## Docker Compose

For a self-hosted Compose deployment, either keep using `.env` (simplest) or mount
a short-lived token and reference a remote backend:

```yaml
backend:
  environment:
    PLEXICHAT_SECRET_BACKEND: vault   # informational; backends are chosen per-ref
  volumes:
    - ./vault-token:/run/secrets/vault-token:ro
```

```yaml
database:
  postgres:
    password: secretref:file:/run/secrets/vault-token
```

## Per-node overlays

A fleet can share one base `config.yaml` and override only host-specific keys with
a node overlay (merged at runtime, never persisted to the base file):

* set `PLEXICHAT_CONFIG_OVERLAY=/etc/plexichat/node.yaml`, or
* drop a `node.yaml` in the config directory.

Overlay values are resolved (including `secretref:`) exactly like the base file.

## Event-driven reload

When Valkey is enabled, a config write on any worker/node publishes to
`plexichat:config:epoch:changed` and every subscriber reloads immediately. The
previous file-stat poll remains the fallback when Valkey is unavailable.

## Rotation runbook

**DB / Valkey / S3 / restic credentials** (referenced via `secretref:`): rotate
the value in the secret manager; the next new connection picks it up. The
Postgres pool re-resolves a `secretref:` password on every new connection, so a
recycled connection uses the new credential without a restart. For a
short-lived/dynamic credential, no action is needed beyond rotation in the
manager.

**KMS-backed KEK** (`encryption.kms`): the KEK is read at first use and cached
in-process. To rotate:
1. Generate a new 32–64 byte key and store it in the secret manager under a new
   `key_ref`.
2. Re-encrypt the keyring: the existing keyring is wrapped by the old KEK, so a
   KEK change requires re-wrapping (use the `rotate-keys` path / re-encrypt the
   keyring with the new KEK) before removing the old key.
3. Update `encryption.kms.key_ref` (or the env var it points at) and restart the
   fleet so every worker reloads the new KEK.
4. Verify `/api/v1/health` is healthy and a decrypt of an existing encrypted
   value succeeds before deleting the old key.

**`media.signing_key` / `applications.webhook_signature_secret`**: generated once
into `config/docker-config.yaml`; rotate by replacing the value and restarting so
all replicas reload the same new value (signed URLs issued before rotation
invalidate — acceptable for a planned rotation).