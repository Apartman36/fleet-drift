# fleet-drift

Lightweight, unified Go `1.27` bare-metal GitOps drift collector and checker. One static binary runs both as a root-owned read-only host collector and as a multi-host CI/CLI drift checker across Linux servers.

## Architecture

```
                         ┌────────────────────────┐
                         │    Declarative YAML    │
                         │ host_vars / topology / │
                         │ docker / fleet.yml     │
                         └───────────┬────────────┘
                                     │ validate / load
                                     ▼
┌──────────────┐   SSH/JSON v1  ┌────────────────────────┐
│ Host(s)      │◄──────────────►│  fleet-drift CLI       │
│  collect     │  (1 conn/host) │  validate | check |    │
│  (read-only, │                │  check --fleet         │
│  fixed argv) │                └───────────┬────────────┘
└──────────────┘                            │
                                            ├── text  (human summary)
                                            ├── json  (schema v1 report)
                                            └── prom  (node_exporter textfile)
```

## Comparison with Argo CD

| Aspect | Argo CD | `fleet-drift` |
|---|---|---|
| Target runtime | Kubernetes clusters | Bare-metal / VM Linux hosts (`systemd`, `apt`, `docker`, mounts, ports) |
| Footprint | Multi-component control plane + Redis + UI | Single static CGO-free Go binary, no daemon or DB |
| Status model | `SyncStatus` + `HealthStatus` | Same two-axis model (`Synced`/`OutOfSync`/`Unknown` + `Healthy`/`Degraded`/`Unknown`) |
| Resource identity | GVK + namespace + name | Canonical `ResourceKey` (`domain/kind/name`) |
| Exceptions | Sync ignores | Dated `drift_ignores:` with required `reason` + UTC `YYYY-MM-DD` `expires` |
| Mutation policy | Automated sync / prune | Strictly read-only audit; manual GitOps apply |

## Quickstart

```bash
# Build static binary with stamped metadata
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X main.version=0.2.0 -X main.commit=$(git rev-parse --short HEAD) -X main.date=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o fleet-drift ./cmd/fleet-drift

fleet-drift version

# Validate declarative baselines (no host access required)
fleet-drift validate \
  --inventory infra-repo/host_vars/db-01.yml \
  --host-topology infra-repo/roles/host_topology/vars/db-01.yml \
  --server-configs infra-repo/roles/server_configs/vars/db-01.yml

# Collect read-only JSON v1 snapshot on a managed host
fleet-drift collect --domain all --profile /etc/fleet-drift/db-01.yml > db-01.json

# Single-host check (offline snapshot or read-only SSH)
fleet-drift check \
  --inventory infra-repo/host_vars/db-01.yml \
  --host-topology infra-repo/roles/host_topology/vars/db-01.yml \
  --snapshot db-01.json

fleet-drift check \
  --inventory infra-repo/host_vars/db-01.yml \
  --host-topology infra-repo/roles/host_topology/vars/db-01.yml \
  --ssh ci-drift@db-01 \
  --profile /etc/fleet-drift/db-01.yml

# Multi-host fleet check with bounded concurrency (1 SSH conn/host)
fleet-drift check --fleet fleet.yml --concurrency 4 --format text
fleet-drift check --fleet fleet.yml --format json
fleet-drift check --fleet fleet.yml --format prom > /var/lib/node_exporter/textfile_collector/fleet_drift.prom
```

### Example `fleet.yml`

```yaml
concurrency: 4
hosts:
  - name: db-01
    ssh: ci-drift@db-01
    profile: /etc/fleet-drift/db-01.yml
    inventory: host_vars/db-01.yml
    host_topology: roles/host_topology/vars/db-01.yml
    server_configs: roles/server_configs/vars/db-01.yml
    domains: [host_topology, systemd, pkg, server_configs]
    timeout: 60s
  - name: dev-01
    snapshot: snapshots/dev-01.json
    inventory: host_vars/dev-01.yml
    docker_inventory: host_vars/dev-01-containers.yml
  - name: prod-01
    ssh: ci-drift@prod-01
    inventory: host_vars/prod-01.yml
    domains: [pkg, docker, caddy]
```

Relative `snapshot`, `inventory`, `host_topology`, `docker_inventory`, and `server_configs` paths resolve relative to the directory containing `fleet.yml`.

## Output Formats (`--format`)

- `text` — concise summary header with per-host and per-domain diffs (secrets redacted).
- `json` — deterministic indented JSON v1 (`Report` for single-host, `FleetReport` for `--fleet`).
- `prom` — Prometheus textfile exposition with single `# HELP`/`# TYPE` headers and sorted series:
  - `fleet_drift_sync_status{host,domain}` (`1`=Synced, `0`=OutOfSync, `-1`=Unknown)
  - `fleet_drift_health_status{host,domain}` (`1`=Healthy, `0`=Degraded, `-1`=Unknown)
  - `fleet_drift_diffs_total{host,domain}`
  - `fleet_drift_ignored_total{host,domain}`
  - `fleet_drift_host_error{host}` (`0`=ok, `1`=error)
  - `fleet_drift_last_run_timestamp_seconds{host}`

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Clean — all checked hosts and domains are `Synced` and `Healthy` with zero host errors |
| `1` | Operational/usage error — invalid CLI flags/config, unsafe profile, or any host error in `--fleet` mode |
| `2` | Drift or policy violation — no operational errors, but at least one host/domain is not `Synced`/`Healthy` |

## Domains

All 9 domains run concurrently under bounded limits with strictly read-only fixed-argv collection:

- `host_topology`: TCP listeners (`ss -tlnp`), `/etc/fstab`, live mounts (`findmnt`), swap (`swapon --show --bytes` + `/dev/mapper` symlink resolution), Docker volumes.
- `systemd`: slices, units, resource caps (`MemoryHigh < MemoryMax`, IEC bytes, `TasksMax`, `TimeoutStopUSec`), security hardening profiles, failed units.
- `pkg`: `dpkg-query -W` versions (supports list and `map[name]version` `declared_packages`), DEB822 `.sources` repos, `/etc/apt/preferences.d/*` strict pin policy, pending security upgradables (`apt-get -s`).
- `docker`: non-secret container metadata only (image, `@sha256:` digest pin, state/status, healthcheck presence, restart policy, memory, memory_swap, CPUs, pids_limit, cgroup_parent/slice, oom_score_adj, stop_timeout_seconds). Supports `docker:`, `container_caps:`, and `expected_containers:` schemas.
- `postgres`: clusters, drop-in settings (PG bool/unit normalization), HBA rules, role configs/grants, `postgresql.auto.conf` override detection, read-only `psql` queries.
- `pgbouncer`: `[databases]`/`[pgbouncer]`/`pgbouncer_hba.conf`, FD budget checks, stat-only TLS metadata, digest-only `userlist.txt` verification.
- `nginx`: path/artifact safety, pure-RE2 inline secret scanner, managed-file SHA-256 vs stat-only `external_secret_files`, `nginx -t` syntax gate.
- `server_configs`: Redis (audit-only + redacted ACL), pgBackRest INI, Prometheus hub YAML + stat-only secret files + `/etc/default/*`, Vector JSON, sysctl (file + live `sysctl -n`), logrotate, UFW baseline rules, Airflow allowlisted non-secret env + read-only `slot_pool` counts. Rejects forbidden secret keys and `server_configs_apply_live: true` / `server_configs_reload_services: true`.
- `caddy`: managed Caddyfile/fragment owner/group/mode + SHA-256 (rejecting `.key`/`.pem`/`.p12`/`.pfx`/`.bak`/`tls/`), `caddy validate` gate via `StatusExecutor`, and optional TLS cert expiry checks (`openssl x509 -noout -enddate`).

## Security Boundaries

- **Zero shell execution**: every subprocess runs via `exec.CommandContext(ctx, absBinary, fixedArgs...)` with explicit timeouts. Zero `sh -c`.
- **No container secrets**: `docker inspect` uses a hardcoded safe JSON template. `.Config.Env`, `.Mounts`, `.HostConfig.Binds`, and `.Config.Healthcheck.Test` are never collected or accepted.
- **Strict collector profile guard**: `--profile` enforces absolute path under `/etc/fleet-drift/`, `os.OpenRoot` + `O_NOFOLLOW`, UID ownership, regular file, and non-symlink, non-group/world-writable checks on base dir, **every intermediate subdirectory**, and the leaf file.
- **SSH injection guards**: `SSHRunner` validates target alias, canonical collector binary path, and remote `--profile` path (`^/etc/fleet-drift/[A-Za-z0-9._/-]+\.ya?ml$`) with `BatchMode=yes`, `StrictHostKeyChecking=yes`, and `--`.
- **Redaction before output**: `domain.Redact` strips URL credentials, bearer/cloud/VCS/bot tokens, private keys, SCRAM hashes, passwords, and inline secret assignments from diffs, errors, and formatted outputs.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the Design It Twice record, JSON v1 schema, and migration roadmap.
