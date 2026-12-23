# Multi-node deployment

The stock `docker/docker-compose.yml` is a **single-host** reference. This guide
covers running Plexichat across multiple hosts/replicas: how traffic is balanced,
how config is kept identical, and what happens on failure. Read
[Production setup](production-setup.md) and [Architecture](architecture.md) first.

## Topology

```
            ┌────────────┐
   clients →│  HAProxy   │  sticky (cookie), drain-aware
            └─────┬──────┘
        ┌─────────┼──────────┐
     backend-1 backend-2 … backend-N   (stateless app, shared nothing)
        └─────────┬──────────┘
      ┌───────────┼─────────────┐
   Postgres     Valkey        S3/volume
 (primary+     (primary +    (shared
  replica)      sentinel)      media)
```

- **Backend is stateless.** Sessions, rate limits, Snowflake node leases, presence
  and the cross-worker event bus all live in Valkey; media in S3 or a shared
  volume; data in Postgres.
- **Valkey is required for N>1.** Without it, events/rate limits/sessions are
  process-local.

## Traffic and stickiness

- The reference client nginx uses `ip_hash` (not consistent hashing; collapses
  behind NAT). For multi-node use the provided `docker/haproxy.cfg`:
  `balance leastconn` + a `PLEXI` cookie for stable stickiness, `option httpchk
  /api/v1/ready` so a **draining** node (503) leaves rotation before its socket
  closes.
- HAProxy `server-template` + Docker DNS `resolvers` re-reads replica IPs; run
  `systemctl reload haproxy` (SIGHUP) after `--scale backend=N`.
- Sticky sessions matter for WebSocket RESUME (and for the HTTP/WS voice signalling plane); raw WebRTC media uses the UDP `30000-30100` range directly and is not balanced by HAProxy. Ordinary HTTP is safe on any worker because state is shared.

## Config equality across nodes

Only *change-signalling* is shared by default (the Valkey epoch). To guarantee
**byte-identical content**:

1. Publish the resolved config once from any node:
   ```python
   from src.core.database import get_valkey_client
   from utils.config.snapshot import publish_snapshot
   import utils.config as config
   publish_snapshot(get_valkey_client(), config.get_all())
   ```
2. Set `PLEXICHAT_CONFIG_SOURCE=valkey` in every backend's `.env` so each node
   overlays the authoritative snapshot at startup (fail-closed on sha/signature
   mismatch; file remains the bootstrap fallback).
3. Verify a node matches the fleet (deploy-time gate):
   ```bash
   make config-verify-nodes      # .ci/tooling/check_config_nodes.py
   ```
4. In CI, `make config-drift` (job `supplychain:config_drift`) fails if the
   committed dump drifts from `src/config_defaults.py`.

For a cross-host deploy without Valkey, ship the same `config/docker-config.yaml`
from config management and enforce equality with a sha sidecar
(`make config-sha` writes `.ci/config.sha256`).

## Failure behaviour

| Failure | Effect | Mitigation |
| --- | --- | --- |
| One backend | Its sockets drop; clients reconnect + RESUME from the Valkey snapshot; events keep flowing via siblings | HAProxy drains (503) before stop; `update_config` start-first on Swarm |
| Valkey | Real-time diverges between workers (reconnect backoff 1→60s); rate limits fall back to per-process; cross-worker RESUME fails → re-IDENTIFY | Valkey Sentinel/Cluster; alert on `cross_worker_listener.status` |
| Postgres | Writes fail fleet-wide (no built-in HA) | Streaming replica + failover (`disaster-recovery.md`) |
| Node config drift | A node serves different config | `config_source=valkey` snapshot + `config-verify-nodes`; alert on `/health.config_sha` divergence |

## Required env for a scaled fleet

```bash
BACKEND_REPLICAS=4          # divides the Postgres connection budget (else socket exhaustion)
VALKEY_ENABLED=true
PLEXICHAT_CONFIG_SOURCE=valkey   # optional authoritative snapshot
```

Comment out the backend `ports` mapping when scaling (host ports bind once). The
startup validator warns if `BACKEND_REPLICAS>1` without Valkey.

## Alerts

- `cross_worker_listener.status` stays `reconnecting`/`disconnected`.
- `/api/v1/health.config_sha` differs across replicas (config divergence).
- `/api/v1/ready` 503 on a node that should be serving (stuck drain).