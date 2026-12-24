# Operator runbook: `sharedcontext-service`

This manual is for an operator who runs a sharedcontext instance on their own infrastructure:
one `sharedcontext-service` process per tenant, its store on a local volume, its log shipped to
an object store. It covers building, configuring and starting a tenant, auth on `/mcp`, GitHub,
backups, upgrades, monitoring and troubleshooting, and assumes no particular platform.

The design behind each part is in the crate's own documents:
[the service](../crates/sharedcontext/docs/service.md),
[the store](../crates/sharedcontext/docs/store/store.md),
[retention](../crates/sharedcontext/docs/retention.md) and
[the GitHub adapter](github-adapter.md).

Contents:
1. [What runs](#1-what-runs)
2. [Install](#2-install)
3. [Configure](#3-configure)
4. [First start](#4-first-start)
5. [Auth on `/mcp`](#5-auth-on-mcp)
6. [GitHub](#6-github)
7. [Storage and backups](#7-storage-and-backups)
8. [Upgrades and rollback](#8-upgrades-and-rollback)
9. [Monitoring](#9-monitoring)
10. [The steward's tool](#10-the-stewards-tool)
11. [The change feed](#11-the-change-feed)
12. [The directory loop, the door and the window list](#12-the-directory-loop-the-door-and-the-window-list)
13. [Keys and tenants](#13-keys-and-tenants)
14. [Troubleshooting](#14-troubleshooting)
15. [Command reference](#15-command-reference)

## 1. What runs

**One process per tenant.** A tenant is one project's log. `sharedcontext-service` is the only
process that opens the tenant's store (the storage engine, fjall, allows one opener), and it
serves from that one process:
- the MCP tools over streamable HTTP at `/mcp`;
- `/healthz`, `/readyz` and `/metrics` (§9);
- the sweeper, which expires lapsed claims every `claim.sweep_s` of the policy (60 s in the
  default policy), signing with the tenant's system key;
- with `adapters`, the projection loop to GitHub (§6), and with `adapters.github_webhook`, the
  webhook intake at `/webhooks/github`;
- with `ship.enabled`, the shipper, which copies the log to an object store (§7);
- with `directory`, the directory loop (§12; with `kind: "http"` in any build, any other directory
  only in a binary that composes a client).

So:
- **Run exactly one process per data directory.** Never two replicas, never a rolling update: the
  old process must have exited before the new one opens the store.
- **The data directory is rebuildable.** It is a cache of the shipped log plus the unshipped tail;
  losing it is a restore (§7.3), and at most one ship interval of acked events is missing from the
  shipped copy.

**Start order.** The listener first (`/healthz` answers, `/readyz` is 503 while the store opens and
`/mcp` answers 503 `starting`), then the store, the bootstrap checks of the keys (§4.7), the first
sweep, `/mcp`, the adapters, the directory loop and the shipper.

**Shutdown** on SIGTERM or SIGINT: the listener stops, then the timers and loops (each after its
pass in flight), the checkpoints are written, one last ship runs (bounded by
`ship.last_ship_timeout_s`, 25 s by default) and the store closes. Give the process a grace period
longer than that bound plus the store's close: 60 s is a safe value. A SIGKILL loses nothing that
was acked (every ack follows an fsync), but the shipped copy then lacks up to one ship interval.

**What the core binary composes.** `sharedcontext-service` built from this crate composes nothing
beyond the core. GitHub is the core's own tracker. Other trackers, a directory client and an
in-process part are plug points that another binary fills, by running the same command line with
its own `Composition` ([service.md](../crates/sharedcontext/docs/service.md), "What a binary
composes"). The core binary therefore refuses:
- an enabled tracker section other than `github` (`TrackerNotInBuild`);
- an enabled `directory` section without `kind: "http"` (`DirectoryNotInBuild`, at start). With
  `kind: "http"` the core binary reads any directory that serves the open contract
  `sharedcontext-directory/1` ([directory-http.md](../crates/sharedcontext/docs/directory-http.md))
  with its own generic client, no composer code;
- any top-level config key that is not one of its own fields (`PartNotInBuild`).

## 2. Install

### 2.1 Build the binaries

| Binary | What it is | Where it runs |
|---|---|---|
| `sharedcontext-service` | the service | the server |
| `sharedcontext-store-check` | the store's offline check (§7.4) | beside the service, on a stopped or restored store |
| `sharedcontext-steward` | the steward's tool: signs the steward's events with the steward's own key (§10) | the steward's workstation, never the server |
| `ticket-mcp` | the MCP tools over stdio against a local store, for development, demos and local agents (`--seed-demo --demo-agent`: a demo project and a throwaway agent key, so a chat agent can claim, note and renew; without `--data` the store is a temporary directory removed on exit) | a workstation |
| `sharedcontext-store-crashwriter`, `sharedcontext-store-latency`, `sharedcontext-store-membound` | test harnesses: the crash and power-loss writer, write latency on a real disk, the memory bound; built only with the `dev-tools` feature, which `cargo install` leaves off | test machines |

From the workspace root:

```bash
# the service and the store check, with the S3-compatible ship target
cargo build --release --locked -p sharedcontext --features s3 \
    --bin sharedcontext-service --bin sharedcontext-store-check

# the steward's tool, for the steward's workstation
cargo build --release --locked -p sharedcontext --bin sharedcontext-steward
```

The binaries are in `target/release/`.

| Feature | Default | What it does | In production |
|---|---|---|---|
| `parquet` | on | the retention module's Parquet segments (§7.7). The service does not use it, so `--no-default-features --features service,s3` builds the service with less | optional |
| `s3` | off | the service's `s3` ship target (any S3-compatible object store); turns on only `store`, and the service's target also needs `service` (on by default). Without it, `ship.target.kind` `s3` is refused (`ShipS3NotBuilt`) | on, unless you ship to a `local` directory |
| `directory-http` | on with `service` | the generic HTTP directory client (`directory.kind: "http"`); alone, for a library that reads a directory without the service | on (with `service`) |
| `dev-signer` | off | the directory loop's `steward_key_file` signer: a test-only exception, since the service would then hold a steward key. Without it, that signer is refused (`DevSignerNotBuilt`) | never |
| `conformance` | off | the conformance suite that a composing binary runs in its CI (service.md) | not a runtime feature |

### 2.2 Build a container image

The image needs:
- the two server binaries, `sharedcontext-service` and `sharedcontext-store-check`; the steward's
  tool stays out, since the steward's key never belongs on the server;
- glibc, libgcc and the CA roots (the object store, the issuer's JWKS and GitHub are reached over
  HTTPS); no shell and no package manager are needed;
- a fixed non-root user, with `/data` (the `data_dir`) writable by it;
- the service as PID 1 with `STOPSIGNAL SIGTERM`: it handles the signal itself and starts no
  child process;
- no secret, at build time or in the image: the config names files or environment variables, and
  the runtime supplies them.

The repository's own [Dockerfile](../Dockerfile) builds such an image (the service with `s3`,
the store check and `ticket-mcp`), and each release publishes it; see the README, "Run with
Docker". To build your own instead, a minimal example. Build it from the workspace root, and keep `target/` and any key-like file
(`*.pem`, `*.key`, `.env`, …) out of the build context with a `.dockerignore`:

```dockerfile
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p sharedcontext --no-default-features --features service,s3 \
        --bin sharedcontext-service --bin sharedcontext-store-check \
 && install -D -m 0755 target/release/sharedcontext-service /out/bin/sharedcontext-service \
 && install -D -m 0755 target/release/sharedcontext-store-check /out/bin/sharedcontext-store-check \
 && install -d /out/data

# glibc, libgcc and the CA roots; no shell. The same Debian release as the build stage.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/bin/ /usr/local/bin/
COPY --from=build --chown=10001:10001 /out/data /data
USER 10001:10001
VOLUME ["/data"]
EXPOSE 7411
STOPSIGNAL SIGTERM
ENTRYPOINT []
CMD ["sharedcontext-service", "--config", "/etc/sharedcontext/service.json"]
```

- Pin both base images by digest in your own copy, and change the digest deliberately.
- There is no `HEALTHCHECK`: the image has no shell or HTTP client to run one. Let the
  orchestrator probe `/healthz` and `/readyz` (§9.1).
- With no entrypoint, another command names its binary: `docker run <image> sharedcontext-store-check …`.
- The service writes only under `data_dir` (and a `local` ship target's `dir`), so a read-only root
  file system works; give it a small writable `/tmp`.

Build it, from the workspace root with the Dockerfile there (or `-f` to where you keep it):

```bash
docker build -t sharedcontext-service:dev .
```

**Try the image locally** as a server runs it: a read-only root, a small `/tmp`, the config and
policy read-only at `/etc/sharedcontext`, the store on a volume, and secrets passed by name
(`-e NAME`, never `-e NAME=value`, which the process list and shell history see):

```bash
docker volume create sharedcontext-local
docker run -d --name sharedcontext-local --read-only --tmpfs /tmp:size=64m -e SC_SYSTEM_KEY \
    -v "$PWD/local:/etc/sharedcontext:ro" -v sharedcontext-local:/data -p 127.0.0.1:7411:7411 \
    sharedcontext-service:dev
curl -s http://127.0.0.1:7411/readyz
docker stop -t 60 sharedcontext-local     # SIGTERM; docker's default 10 s is below the last ship's bound
docker run --rm -v sharedcontext-local:/data -v "$PWD/local:/etc/sharedcontext:ro" \
    sharedcontext-service:dev sharedcontext-store-check /data/store 0 --policy /etc/sharedcontext/policy.json
```

`local/` holds `service.json` and `policy.json` (§4). Inside a container the listener must be off
loopback (`"listen": "0.0.0.0:7411"`), which only `profile: production` allows, with an `auth`
section (§4.3); `data_dir` is `/data`, and a `local` ship target under `/data` needs no object
store.

### 2.3 Running on Kubernetes (example)

Nothing in the service depends on Kubernetes. Where you use it, the settings that matter are
these:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata: { name: sharedcontext }
spec:
  replicas: 1                          # never more: the store has one opener
  strategy: { type: Recreate }         # never a rolling update
  selector: { matchLabels: { app: sharedcontext } }
  template:
    metadata: { labels: { app: sharedcontext } }
    spec:
      terminationGracePeriodSeconds: 60   # above ship.last_ship_timeout_s (25) plus the close
      securityContext: { runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, fsGroup: 10001 }
      containers:
        - name: service
          image: <registry>/sharedcontext-service@sha256:<digest>
          command: [sharedcontext-service, --config, /etc/sharedcontext/service.json]
          ports: [ { containerPort: 7411 } ]
          envFrom: [ { secretRef: { name: sharedcontext-secrets } } ]   # the variables the config names
          livenessProbe: { httpGet: { path: /healthz, port: 7411 } }
          readinessProbe: { httpGet: { path: /readyz, port: 7411 } }
          securityContext: { readOnlyRootFilesystem: true, allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
          volumeMounts:
            - { name: data, mountPath: /data }
            - { name: config, mountPath: /etc/sharedcontext, readOnly: true }
            - { name: tmp, mountPath: /tmp }
      volumes:
        - { name: data, persistentVolumeClaim: { claimName: sharedcontext-data } }   # ReadWriteOnce
        - { name: config, configMap: { name: sharedcontext-config } }               # service.json, policy.json
        - { name: tmp, emptyDir: { sizeLimit: 64Mi } }
```

- Liveness is `/healthz` only, so a long store open or rebuild (503 on `/readyz`) never restarts
  the pod. The kubelet probes with the pod IP as `Host`, which `/healthz` and `/readyz` answer.
- `http.allowed_hosts` lists the Service's names that clients use (`<svc>`, `<svc>.<ns>`,
  `<svc>.<ns>.svc`, `<svc>.<ns>.svc.cluster.local`).
- A one-off command (`--restore`, `--ship-once`, the store check) runs as a Job that mounts the
  same volume, config and secrets, only after the Deployment is scaled to 0 and its pod is gone
  (§7.3). Give the Job the same resource requests and limits as the Deployment, so a quota that
  admits one admits the other.
- A network policy that admits ingress on the service port only, from the clients and the
  metrics scraper, is a good default.
- A config change in a ConfigMap does not restart the pod: restart it (§8.3).

## 3. Configure

### 3.1 Files, keys and secrets

- **`service.json`**: one JSON document, `"format": "sharedcontext-service/1"`. It is parsed
  strictly: an unknown field is refused (`UnknownField`), and a parse error names the line and
  column, never the text. Relative paths resolve against the config file's directory.
- **`policy.json`**: the tenant's policy document (rules and the initial registry of public
  keys; not a secret). It is written once, by `--init-policy` (§4.2). After the first start the
  registry and the params change only through steward-signed `project.policy_set` events (§10),
  never by editing this file (§14.2).
- **Keys.** A key is a 32-byte Schnorr (BIP-340) secret in hex, for example from
  `openssl rand -hex 32`. Each key has one role in the registry:

  | Key | Role | Held by |
  |---|---|---|
  | the system key | `system` | the service: it signs the sweeper's expiries and the log's own reactions |
  | one key per adapter | `adapter` | the service: each adapter signs with its own |
  | the steward's key | `steward` | a person, on their own workstation; the service only needs its public key |
  | an agent's key | `agent` | the agent; registered with its sponsor as `owner` |

- **Secrets.** Every `*_file` field has an `*_env` twin naming an environment variable. Give
  exactly one of the two (`SecretSource`). A file must exist and be readable by its owner only, no
  group or other bits (`KeyFileMissing`, `KeyFileReadable`). A variable must be set and not empty
  (`SecretEnvMissing`). A value that does not parse is `KeyFileInvalid` or `SecretEnvInvalid`. No
  value, and no error that could quote one, is ever printed.

### 3.2 Config reference

**Top level**

| Field | Default | Meaning |
|---|---|---|
| `format` | required | `"sharedcontext-service/1"` (otherwise `Format`) |
| `profile` | `test` | `test` or `production` (§3.3) |
| `tenant` | required | the tenant's name: the `tenant` label on every metric and log line, and the default ship prefix |
| `data_dir` | required | the store (`store/`) and the service's own files (`ops/`) (§7.1) |
| `policy_file` / `policy_env` | none | the policy document. None: the built-in default policy, which registers the public test fixture's keys (anyone can derive their secrets): demos only, refused under `production` |
| `system_key_file` / `system_key_env` | required | the tenant's system key |
| `listen` | required | `ip:port`; a loopback address under `test` |
| `http.allowed_hosts` | `[]` | the host names, besides loopback, that `/mcp` and `/webhooks/github` answer (§9.1). Plain host names: no scheme, port, path, wildcard or IP literal (`AllowedHost`) |
| `cors.allowed_origins` | `[]` | browser origins allowed on `/mcp`: loopback origins with an explicit port (`http://127.0.0.1:<port>`, `http://localhost:<port>`, `http://[::1]:<port>`). `null` and `*` are refused (`CorsNullOrigin`, `CorsWildcard`), anything else too (`CorsNotLoopback`). Requests with no `Origin` header are not affected |
| `store` | | the store's settings (below) |
| `ship` | none | log shipping (below, §7.2) |
| `auth` | none | auth on `/mcp` (below, §5) |
| `adapters` | none | GitHub and tracker plug-ins (below, §6) |
| `directory` | none | the directory loop (below, §12) |
| `feed.changes` | `false` | serve the change feed tool `changes` (§11) |
| `reads.lineage` | `false` | serve the read-only tool `lineage` |
| any other key | | the section of an in-process part a composing binary runs; refused when no part of the build reads it (`PartNotInBuild`) |

**`store`**

| Field | Default | Meaning |
|---|---|---|
| `idem_retention_days` | `30` | how long a client id stays bound to its event; `null` keeps it forever; `0` is refused at open |
| `group_commit_ms` | `0` | an extra hold before a group commit, in ms (at most 5). Leave it at 0 unless clients pipeline |
| `on_policy_mismatch` | `refuse` under `production`, `report` under `test` | what the open does when the policy differs from the store's record (§14.2) |
| `past_skew_s` | `900` | the past bound: an event of a covered role whose `created_at` is earlier than its receipt minus this is refused `past_timestamp`. `null` switches it off (`test` only: `PastSkewOffInProduction`); `0` is refused (`PastSkew`) |
| `past_skew_roles` | `["agent"]` | the registry roles the bound covers, from `agent`, `person`, `steward`, `system`, `adapter`; empty or unknown is refused (`PastSkew`) |

**`ship`** (checked whenever it is present, enabled or not: `--ship-once` and `--restore` read it)

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `false` | run the shipper |
| `target.kind` | required | `local` or `s3` |
| `target.dir` | | `local`: the directory that stands in for a bucket (created if missing) |
| `target.endpoint` | | `s3`: the endpoint URL. No `user:password@` (`ShipEndpointUserinfo`) |
| `target.bucket` | | `s3`: the bucket |
| `target.region` | `us-east-1` | `s3`: the region (some providers want `auto`) |
| `target.access_key_id_env`, `target.secret_access_key_env` | | `s3`: the names of the variables holding the credentials (never values) |
| `prefix` | `tenants/<tenant>/log` | the object prefix: a relative path, no empty, `.` or `..` parts |
| `interval_s` | `10` | seconds between ships (at least 1) |
| `last_ship_timeout_s` | `25` | the bound on the last ship at shutdown (at least 1) |

**`auth`** (§5)

| Field | Default | Meaning |
|---|---|---|
| `issuer` | none | the identity service's issuer URL; discovery at `<issuer>/.well-known/openid-configuration` |
| `audience` | none | this tenant's `/mcp` URI, the token's `aud` |
| `org` | none | the org this tenant belongs to |
| `org_claim` | `org` | the token claim that carries the org |
| `jwks_cache_s` | `300` | how long fetched keys are used before a refetch (1 to 86400) |
| `agents` | `{}` | an agent's user id (the token's `act.sub`) → its public keys (x-only, 64 lowercase hex) |
| `services.<name>.digest` | required | `sha256:<64 lowercase hex>` of the component's credential |
| `services.<name>.keys` | `[]` | the public keys the component may sign writes with; none: reads only |
| `services.<name>.tools` | required | the MCP tools it may call (tools of the work contract) |
| `raw_key_prefixes` | `[]` | prefixes of the directory's raw API keys; a bearer that starts with one is refused as `raw_key` |

`issuer`, `audience` and `org` go together: all three or none.

**`adapters`** (§6)

| Field | Default | Meaning |
|---|---|---|
| `github` | none | one object, or a list with one entry per repository |
| `github[].enabled` | `false` | run this lane |
| `github[].base_url` | required | the GitHub API, for example `https://api.github.com` |
| `github[].host` | `github.com` | the host the repository is named under in the log |
| `github[].owner`, `github[].repo` | required | the repository |
| `github[].repo_id` | none | the code host's repository id this entry is bound to (§6.6) |
| `github[].token_file` / `token_env` | | a static token, sent as is |
| `github[].app.app_id`, `app.installation_id` | | a GitHub App installation (numeric ids); instead of a token |
| `github[].app.private_key_file` / `private_key_env` | | the App's private key (the PKCS#1 PEM GitHub issues) |
| `github[].adapter_key_file` / `adapter_key_env` | required | the lane's adapter key |
| `github[].writes_per_minute` | `60` | the budget for content-creating calls |
| `github[].body_sections` | `false` | on an issue someone else opened and linked, write only a marked section of its body ([github-adapter.md](github-adapter.md) §2) |
| `reconcile_s` | `900` | seconds between reconciles |
| `poll_ms` | `2000` | how often the projection loop reads new events |
| `retry.max_attempts` | `5` | failed attempts before a node is parked |
| `retry.backoff_base_ms`, `retry.backoff_max_ms` | `2000`, `300000` | the wait after the n-th failure: base · 2^(n−1), at most max |
| `github_webhook.enabled` | `false` | serve `POST /webhooks/github` |
| `github_webhook.secret_file` / `secret_env` | | the webhook secret GitHub signs deliveries with |
| `<name>` | | a tracker plug-in's section (`enabled`, `api`, `config`, `adapter_key_file` / `adapter_key_env`), in a composing binary only. A name is 1 to 32 of `a-z`, `0-9`, `_`, `-`, starting with a letter and not with `github` |

**`directory`** (§12; with `kind: "http"` in any build, otherwise a composing binary only)

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `false` | run the loop |
| `kind` | none | the client: none, the composing binary's; `http`, the core's generic client of the open contract `sharedcontext-directory/1` ([directory-http.md](../crates/sharedcontext/docs/directory-http.md)). Any other value is refused |
| `base_url` | required | the directory's URL; with `kind` `http`, the contract's base (`https://<directory>/sharedcontext-directory/v1`) |
| `org_id` | required | the org whose members the log follows |
| `credential_file` / `credential_env` (also spelled `token_file` / `token_env`) | required | the bearer credential for the member reads |
| `interval_s` | `60` | seconds between passes; the first pass comes one interval after start |
| `page_size` | `200` | members per page (`limit`), 1 to 500 |
| `max_pages` | `1000` | a read of more pages fails (a cursor that never ends), at least 1 |
| `timeout_s` | `15` | seconds per request (connect and response), 1 to 300 |
| `signer.kind` | `hold` | `hold` (sign nothing; queue the drafts for a steward) or `steward_key_file` (tests only, `dev-signer` builds) |
| `signer.key_file` / `key_env`, `signer.sign_kinds` | | `steward_key_file` only: the steward key, and which drafts it signs (`pause`, `retire`, `profile`; default `pause` and `retire`; never `new_sponsor`) |
| `member_read` | `false` | the credential is a member-read credential scoped to one org's member listing (§12) |
| `door` | `false` | check person and steward signer keys at `/mcp` against the directory (§12) |
| `window_list` | `false` | list what a stopped key signed in its last window (§12) |

### 3.3 Profiles

`test` (the default) is for development and tests: nothing in it reaches a live party.
`production` is for a real tenant.

| Rule | `test` | `production` |
|---|---|---|
| `listen` | loopback only (`NonLoopbackListen`) | any address; off loopback, an `auth` section is required (`AuthRequired`) |
| outside URLs (`adapters.github[].base_url`, a tracker's `config.base_url`, `directory.base_url`, the `s3` endpoint, `auth.issuer`, `auth.audience`) | loopback (`NonLoopbackGithub`, `NonLoopbackDirectory`, `NonLoopbackShip`, `NonLoopbackIssuer`); `audience` any absolute http(s) URI | `https://` with a host name, not an IP literal or `localhost` (`NotHttps`) |
| tracker plug-ins | `api: fake` only (`LiveTrackerApi`) | no fake (`FakeInProduction`); the plug-in must have a live client (`TrackerNotBuilt`) |
| the policy | optional (the default policy is for demos) | required (`NoPolicyInProduction`) |
| `store.past_skew_s: null` | allowed | refused (`PastSkewOffInProduction`) |
| `store.on_policy_mismatch` default | `report` | `refuse` |
| the directory loop | `hold`, or `steward_key_file` in a `dev-signer` build | only with `member_read` (`DirectoryInProduction`) and `signer.kind` `hold` (`DirectorySigner`) |
| `/mcp` from loopback with no `Authorization` header | served unchecked | needs a bearer, like every request |

In every profile `directory.signer.kind` `directory_role` is reserved and refused
(`DirectoryRoleNotBuilt`).

## 4. First start

A new tenant needs its own policy before its first start: at start the service checks that every
key it holds has its role in the registry in force, and the built-in policy knows only the public
fixture's keys. The steps below are for a `production` tenant; §4.8 is a quick local trial.

### 4.1 Keys

On the server's secret store, generate the system key and one key per adapter you will enable,
each with `openssl rand -hex 32`, and make them available to the service as variables or 0600
files. Keep values off command lines; in bash:

```bash
export SC_SYSTEM_KEY=$(openssl rand -hex 32)
```

The tenant's first **steward** is a person who holds their own key. They print its public key
with their own tool, the key read from a variable that `read -s` set:

```bash
read -rsp 'steward key: ' SC_STEWARD_KEY; echo; export SC_STEWARD_KEY
sharedcontext-steward pubkey --key-env SC_STEWARD_KEY
unset SC_STEWARD_KEY
```

### 4.2 The policy

`--init-policy` writes the default policy with `actors` replaced by the steward (`steward`), the
system key (`system`, owned by the steward) and the key of each **enabled** adapter in the config
(`adapter`, owned by the steward). It loads the config with all its checks first, so the config
it reads must pass them without a policy: use a small config with the `test` profile that names
the same keys (the system key the service will run with), for example `init.json`:

```json
{
  "format": "sharedcontext-service/1",
  "tenant": "tenant-a",
  "data_dir": "init-data",
  "system_key_env": "SC_SYSTEM_KEY",
  "listen": "127.0.0.1:7411"
}
```

```bash
sharedcontext-service --init-policy policy.json --steward <steward pubkey, 64 hex> --config init.json
```

It prints `wrote policy.json (policy sha256:<hex>): …`. Record that digest (§4.6). It refuses to
overwrite an existing file. The store is not opened. To register adapter keys at the same time,
add their `adapters.github` entries to `init.json` (under `test` with a loopback `base_url`; the
token or App key must be present, since the load checks it); otherwise the steward registers them
later with `policy-set` (§6.3). Agents are never written here: an agent has a sponsor and is
registered later (§13.1).

### 4.3 The config

A production config, with the policy beside it:

```json
{
  "format": "sharedcontext-service/1",
  "profile": "production",
  "tenant": "tenant-a",
  "data_dir": "/data",
  "policy_file": "policy.json",
  "system_key_env": "SC_SYSTEM_KEY",
  "listen": "0.0.0.0:7411",
  "http": {"allowed_hosts": ["sharedcontext.internal.example.com"]},
  "ship": {
    "enabled": true,
    "target": {"kind": "s3", "endpoint": "https://objects.example.com", "bucket": "sharedcontext-logs",
               "access_key_id_env": "SC_SHIP_ACCESS_KEY_ID", "secret_access_key_env": "SC_SHIP_SECRET_ACCESS_KEY"}
  },
  "auth": {
    "services": {
      "steward-tool": {"digest": "sha256:<64 hex>", "keys": ["<steward pubkey, 64 hex>"], "tools": ["submit", "draft", "state", "stats"]}
    }
  }
}
```

- **The steward tool's credential.** Under `production` every `/mcp` request needs a bearer,
  loopback included. Generate a credential for the steward's tool and put only its digest in
  `auth.services`:

  ```bash
  export SC_STEWARD_BEARER=$(openssl rand -hex 32)
  printf %s "$SC_STEWARD_BEARER" | sha256sum      # write sha256:<this hex> as the digest
  ```

  `printf` is a shell builtin, so the value does not reach the process list. The steward keeps
  the credential; the server keeps the digest.
- **The object store.** Scope the credential to the bucket, by the prefix `tenants/<tenant>/`
  where the provider allows it. Turn bucket versioning on if offered, and put no object lock and
  no expiring lifecycle rule on the prefix.
- **The volume** for `data_dir`: at least twice the expected log, at about 1 KB per event (§7.8).

### 4.4 Start

```bash
sharedcontext-service --config /etc/sharedcontext/service.json
```

It prints `listening <addr>` on stdout once `/mcp` is served, and JSON log lines on stderr (§9.4).
On an empty `data_dir` the store records the policy as its own (`meta/policy`); the `store_open`
line carries its digest as `policy`.

### 4.5 `project.created`

The store has no project yet. The steward signs `project.created` with their own key and sends it
to `/mcp` `submit`. The tool sends only to a loopback `http://` URL, so run it where the service's
port is reachable on loopback: on the host, or through a tunnel (`ssh -L 7411:127.0.0.1:7411 …`,
`kubectl port-forward …`). `--policy` is the tenant's policy file and `--policy-digest` the
digest the service runs under (the `policy` of the `store_open` line, the one `--init-policy`
printed):

```bash
read -rsp 'steward key: ' SC_STEWARD_KEY; echo; export SC_STEWARD_KEY
read -rsp 'steward tool credential: ' SC_STEWARD_BEARER; echo; export SC_STEWARD_BEARER
sharedcontext-steward project-created --key-env SC_STEWARD_KEY --policy policy.json \
    --policy-digest sha256:<store_open's policy> --name tenant-a \
    --repo github.com/<owner>/<repo> --default-branch main \
    --submit http://127.0.0.1:7411/mcp --bearer-env SC_STEWARD_BEARER
unset SC_STEWARD_KEY SC_STEWARD_BEARER
```

- The tool refuses the file unless its digest is the one given (naming both), and a key that is
  not the policy's `steward`. `project.created` cannot be redone (a second one is refused), so a
  stale or edited file must not get this far.
- `--repo` and `--default-branch` are optional; `--repos` lists several repositories (§10).
- Before sending, it prints a summary of the signed event on stderr. On success it prints one
  line, `{"submitted": <event id>, "type": "project.created", "project": "pj_<ULID>", "result": {"seq": 1, …}}`:
  record the project id. A refusal by the log is printed with its reason. Without `--submit` it
  prints the signed event instead, for submission another way.
- Without `--bearer-env` under `production` the submit gets 401, and the tool says so. The
  credential's `auth.services` entry must hold the steward's public key in `keys` and `submit` in
  `tools`.

The service never signs `project.created` or `project.policy_set`.

### 4.6 Check and record

- `/readyz` answers 200 (§9.2).
- The `store_open` line has `"store_policy": "matches"` and a `policy` digest.
- With shipping on, within one `ship.interval_s` of the first event the prefix holds a first
  segment, its manifest and `policy-<hex>.json`, the policy under the same digest.
- **Record the policy digest** with your operations records. It is the out-of-band reference for
  every later policy question (§7.3, §14.2). The digest is over the policy's canonical JSON, so
  `sha256sum policy.json` does not give it: take it from the service's output (`--init-policy`,
  `store_open`, a refusal or a restore line).

### 4.7 When the start fails on a key

- `bootstrap: the system key … is not registered`: the policy in force does not know the tenant's
  system key. The message says which case it is: no `policy_file` (the default policy is in force:
  run §4.2), a `policy_file` without the key (add it to `actors` with role `system`, or rewrite
  the file with §4.2 before the first start), or a running tenant whose latest
  `project.policy_set` dropped it (a steward registers it again).
- `bootstrap: system key … has role …`, or another key with the wrong role (`KeyRole`): the
  registry gives the key another role.
- `KeyRole` also refuses an adapter key that is the system key, or two adapters sharing one key:
  each adapter signs with its own.

### 4.8 A local trial

Under `test`, a loopback request without an `Authorization` header is served unchecked, so a
local trial needs no auth section:

```bash
export PATH="$PWD/target/release:$PATH"     # from the workspace root, after §2.1
mkdir trial && cd trial
export SC_SYSTEM_KEY=$(openssl rand -hex 32) SC_STEWARD_KEY=$(openssl rand -hex 32)
cat > service.json <<'EOF'
{"format": "sharedcontext-service/1", "tenant": "trial", "data_dir": "data",
 "system_key_env": "SC_SYSTEM_KEY", "listen": "127.0.0.1:7411"}
EOF
sharedcontext-service --init-policy policy.json \
    --steward "$(sharedcontext-steward pubkey --key-env SC_STEWARD_KEY)" --config service.json
# add "policy_file": "policy.json" to service.json, then:
sharedcontext-service --config service.json &
until curl -sf http://127.0.0.1:7411/readyz > /dev/null; do sleep 1; done   # the store is open
sharedcontext-steward project-created --key-env SC_STEWARD_KEY --policy policy.json \
    --policy-digest sha256:<the digest printed above> --name trial --submit http://127.0.0.1:7411/mcp
```

## 5. Auth on `/mcp`

Every write is already authenticated by its signature. Auth on `/mcp` decides who may **read** a
tenant's tickets and whose **writes are taken at all**. It never stands in for a signature: an
authenticated caller's unsigned or wrongly signed write is refused by the log as before. The
service holds no credential for the identity service. Details:
[service.md](../crates/sharedcontext/docs/service.md), "MCP auth".

### 5.1 Two kinds of bearer

Both come in `Authorization: Bearer …`.

**An exchanged token** from an identity service, accepted when `auth.issuer`, `auth.audience` and
`auth.org` are set. It is the result of an OAuth token exchange (RFC 8693): an agent acting for a
user.
- **Discovery and keys.** The service reads `<issuer>/.well-known/openid-configuration`, then its
  `jwks_uri`, which must be on the issuer's origin. Neither needs a credential.
- **Checks.** RS256 only. `iss` = `auth.issuer` and `aud` = `auth.audience`, compared exactly.
  `exp` with at most 30 s skew and at most 600 s ahead (an `iat` or `nbf` more than 30 s ahead is
  refused too). `sub`, `jti`, and `act.sub` present and different from `sub`. A `crit` header is
  refused.
- **The org.** The claim named by `auth.org_claim` (default `org`) must equal `auth.org`,
  otherwise 403. `org_claim` lets any identity service behind the issuer carry the org in its own
  claim; it is 1 to 64 printable characters and not one of the claims the other checks read
  (`iss`, `aud`, `exp`, `iat`, `nbf`, `sub`, `jti`, `act`, `scope`).
- **Key cache.** Keys are kept `jwks_cache_s` (300 s by default). One fetch runs at a time: a
  cached `kid` is answered at once while a stale set refreshes in the background, and an unknown
  `kid` waits for at most one fetch, at most 2 s. A fetch starts at most once a second after the
  last one completed, backing off to 30 s after failures (each logged as `jwks_fetch`). A failed
  refetch keeps the keys already fetched, for at most 24 h past `jwks_cache_s`.
- **Pause.** There is no introspection: a paused agent keeps its reads for at most one token
  lifetime (600 s at most).
- With `auth.org` set and the policy's join keys on (`join_keys.enabled`), the log also refuses a
  `project.created` whose `org_id` names another org (`invalid_value`); one without an `org_id` is
  accepted.

**A service credential** for each of the tenant's own components (the steward's tool, a bridge, a
relay): a random secret the component holds, kept in the config only as
`"digest": "sha256:<hex>"` (`printf %s "$credential" | sha256sum`). The digest is unsalted
SHA-256, adequate only for a high-entropy secret: generate each from at least 32 random bytes
(`openssl rand -hex 32`), never a chosen password. Each component has its own; two entries with
one digest are refused.

### 5.2 Scopes and signer binding

- **Scopes** are tool sets, from the token's `scope`:
  - `tickets:read`: `next`, `ready`, `context`, `subscribe`, `state`, `stats`, `draft`, and,
    when served, `changes`, `lineage`, `claim_state`, `run_events`;
  - `tickets:claim`: `claim`, `claim_next`, `renew`, `release`;
  - `tickets:write`: `submit`, `close` and the other write tools.

  A service credential lists its `tools` instead. `emit` and `advance_time` are in no scope.
- **Signer binding.** A call of a claim or write tool is taken only when every key it names (the
  `event`'s `pubkey`, the `pubkey` and `actor` arguments) is one of the caller's keys and is in
  the log's registry in force. Otherwise the answer is `403 signer_not_caller`, before the log
  sees the call, so it leaves no reject journal entry. `claim_next` (and `claim` without `event`
  and `node`) must name its claimant's `pubkey`.
- **A caller's keys.** An agent's keys are `auth.agents[act.sub]`; an agent not listed may read
  but not write. A service credential's keys are its `keys`.

### 5.3 Loopback

Under `test`, a request from a loopback peer with no `Authorization` header is served unchecked;
one with a header is checked. Under `production` every request needs a bearer, loopback included.
A CORS preflight needs none. A `production` service listening on loopback with no `auth` section
serves `/mcp` to anyone who reaches that loopback.

### 5.4 Answers

- A missing or failing bearer is `401` with `WWW-Authenticate: Bearer`. A token for another org,
  a tool outside the caller's scope, or a write the caller may not sign is `403`. The JSON body
  says `reason`; the token is never echoed or logged.
- With auth on, the body of a `/mcp` request is read before it is passed on: one that is not
  JSON-RPC is `400`, one over 8 MiB `413`.
- `sharedcontext_mcp_auth_refused_total{reason}` counts the refusals. The reasons:

  | Status | Reasons |
  |---|---|
  | 401 | `missing`, `malformed`, `raw_key` (a bearer with one of `raw_key_prefixes`: a raw directory key instead of an exchanged token), `unknown_credential`, `alg`, `crit`, `unknown_kid`, `jwks_unavailable`, `signature`, `issuer`, `audience`, `expired`, `lifetime`, `not_yet_valid`, `claims`, `no_actor` |
  | 403 | `org`, `scope`, `signer_not_caller` |
  | 400, 413 | `body` |

### 5.5 Refusals at load

| Refusal | Why |
|---|---|
| `AuthRequired` | `production` with a `listen` off loopback and no `auth` section |
| `NotHttps` (`auth.issuer`, `auth.audience`) | under `production`, not `https://` with a host name |
| `NonLoopbackIssuer` | under `test`, an issuer that is not a loopback URL |
| `AuthPlaintextSecret` | a service entry with a `secret`, or a `digest` that is not `sha256:<64 lowercase hex>` (the value is never quoted) |
| `Auth` | `issuer`, `audience` and `org` not all three or none; an empty `org`; `jwks_cache_s` not 1 to 86400; a key that is not 64 lowercase hex; a service with no tools, a tool outside the work contract, or a digest shared with another service; `agents` without an issuer; a section that accepts no caller; an `org_claim` without an issuer, or one that is not a valid claim name |

### 5.6 Reaching `/mcp` from outside the host

Put a TLS-terminating proxy or ingress in front of the service and route **only** `/mcp` (and
`/webhooks/github`, if GitHub delivers to it, §6.5) to it; never serve either over cleartext.
Then:
1. Add the public host name to `http.allowed_hosts`, keeping the internal names. Any other `Host`
   still gets 403, and `/healthz`, `/readyz` and `/metrics` never answer a host name (§9.1).
2. Set `auth.issuer`, `auth.audience` = `https://<public host>/mcp` and `auth.org` (and
   `auth.org_claim` if the identity service carries the org in another claim). Keep
   `auth.services`: the components keep their credentials, so turning the route on changes no
   client.
3. For each agent that writes, add its user id and keys to `auth.agents`, and register its keys in
   the log with a steward-signed `project.policy_set` (§13.1).
4. Restart (§8.3) and check from outside:
   - `POST https://<host>/mcp` with no bearer → `401` with `WWW-Authenticate: Bearer`;
   - a token for another org → `403`; a token whose `aud` is not `https://<host>/mcp` → `401`;
   - any path other than the routed ones → not served by the service (the proxy's `404`);
   - `POST http://<host>/mcp` (cleartext) must not reach the service: a refused connection, the
     proxy's `404` or a redirect to `https://` is fine; a `401` with `WWW-Authenticate: Bearer`
     means `/mcp` is served over cleartext, so take the route down;
   - a valid token with `tickets:read`: `tools/list` → `200`;
   - `sharedcontext_mcp_auth_refused_total{reason}` counts the refusals above.

To roll back, remove the route; the service keeps accepting the components' credentials, and an
issuer left in the config is harmless without a route.

## 6. GitHub

The GitHub adapter projects the log's human-level nodes (epics, issues, changes) to GitHub Issues
and a sticky comment on each change's pull request, and takes GitHub's pull-request and issue
events back as signals. What it reads and writes: [github-adapter.md](github-adapter.md).

### 6.1 The GitHub App

Create a GitHub App and install it on the repositories the tenant projects to. Its permissions,
events, webhook URL and secret are in [github-adapter.md](github-adapter.md) §1. **Pull requests:
Read and write** is required: without it every change node fails and parks (§14.7).

### 6.2 The config

```json
"adapters": {
  "github": {
    "enabled": true,
    "base_url": "https://api.github.com",
    "owner": "<owner>", "repo": "<repo>",
    "app": {"app_id": "<numeric>", "installation_id": "<numeric>", "private_key_env": "SC_GITHUB_APP_KEY"},
    "adapter_key_env": "SC_GITHUB_ADAPTER_KEY"
  },
  "github_webhook": {"enabled": true, "secret_env": "SC_GITHUB_WEBHOOK_SECRET"}
}
```

- **The token.** Either an App installation (`app`: the service mints an installation token with
  the App's JWT, keeps it 50 minutes, or until 5 minutes before it expires if sooner, and mints a
  new one on the next request after that or once after a 401), or a static `token_file` /
  `token_env`, sent as is. An installation token lapses after an hour, so a static one suits tests
  and short runs only. Give one or the other, not both.
- The App's private key never reaches the projector, the renderer or a log line.

### 6.3 The adapter key

Each lane signs its events (`ref.set`, `adapter.synced`, `change.external_event`,
`external.state_changed`) with its own adapter key, registered with role `adapter` and the
steward as `owner`. `--init-policy` registers it when the entry was enabled in the config it read
(§4.2). Otherwise the steward adds it with `sharedcontext-steward policy-set` (§10) before the
adapter is enabled: at start the service checks the key's role (`KeyRole`).

### 6.4 The projection loop

- **One loop, one checkpoint per lane.** Every `adapters.poll_ms` the loop reads the events after
  each lane's checkpoint (`ops/adapter-<lane>`), maps each event's node to the human-level node it
  shows on, projects each such node once, and appends what the adapter returns. An event a lane's
  own key signed does not trigger that lane again.
- **Reconcile.** Every `adapters.reconcile_s` (900 s) a reconcile compares each projected node with
  GitHub and corrects drift.
- **Retry, then park.** A node whose projection fails is retried with backoff
  (`retry.backoff_base_ms` · 2^(n−1), at most `retry.backoff_max_ms`), holding the lane's
  checkpoint. After `retry.max_attempts` it is parked in `ops/adapter-<lane>.parked` (reason, last
  error, attempts) and the checkpoint moves past it. A newer event on the node, or a reconcile,
  tries it again; a success unparks it. An event the lane's own key signed is not a newer event
  for that lane: its node waits for the reconcile.
- **Readiness.** A lane whose last pass failed, or that has a node in retry, makes `/readyz` 503
  (`last pass failed: …`, or `<n> node(s) retrying; …`). Parked nodes are degraded detail only:
  `degraded.<lane>.parked` and `sharedcontext_adapter_parked{adapter}` (§14.7).

### 6.5 The webhook

With `adapters.github_webhook.enabled`, `POST /webhooks/github` takes GitHub's deliveries. It needs
at least one enabled `adapters.github` entry to route to, and its secret.
- **Authentication** is the delivery's own `X-Hub-Signature-256` HMAC over the body, checked
  against the secret. No bearer, no CORS.
- **The `Host` rule** is `/mcp`'s: loopback and `http.allowed_hosts`. Put the public host GitHub
  delivers to in `http.allowed_hosts`, and route the path through the same TLS proxy as `/mcp`
  (§5.6).
- **Routing.** A delivery goes to the lane of the repository it names. A delivery from a
  repository the project does not list (`not_listed`), that no entry holds (`no_instance`) or
  whose repository id is not the entry's `repo_id` (`id_mismatch`) is answered `202`, dropped and
  counted, never handed to another lane.
- **What it appends.** `change.external_event` and `external.state_changed`, signed by the lane's
  adapter key, then a re-read of the entity after the answer. A redelivery is answered `202` with
  `"appended": 0, "duplicates": 1`.
- **Answers:**

  | Status | When |
  |---|---|
  | `202` | taken (with what it appended), a `ping`, or dropped (with the reason) |
  | `400` | no `X-GitHub-Event` or `X-GitHub-Delivery`; a body that is not JSON; after the signature, an `X-GitHub-Event` that is not 1 to 64 of `[a-z0-9_]` or an `X-GitHub-Delivery` that is not 1 to 64 of `[A-Za-z0-9-]` |
  | `401` | a missing or bad signature (counted as `bad_signature`) |
  | `404` | the intake is off |
  | `413` | a body over 25 MiB |
  | `500` | the log refused the delivery's events; GitHub keeps it for redelivery |
  | `503` | the log has no project yet, or the lanes are not built |

- **Where to look.** `degraded.github_webhook.dropped` on `/readyz` (counts by reason since start)
  and the log lines `github_webhook`, `github_webhook_dropped`, `github_webhook_failed` and
  `github_webhook_reread` (§9.4).

### 6.6 More than one repository

A project lists its repositories, and each has its own `adapters.github` entry, adapter key,
checkpoint and lane. The first entry's lane is named `github`; every other entry's is
`github~<owner>~<repo>`. A lane projects only the nodes that resolve to its repository.

A single-repository tenant needs nothing: its single `adapters.github` object reads as a
one-entry list. To add a repository, in this order:

1. **Check the store** (`sharedcontext-store-check <store> <head>`, §7.4). `repo_flags` counts the
   changes whose pull request lives in another repository than the one they resolved to;
   `first_repo_flags` names up to five (`{node, repo, pr_repo}`). They resolved to the project's
   primary repository and the check still passes. Note them for step 4.
2. **Scope every adapter key** with one steward `project.policy_set` (§10): the GitHub key gets the
   repo key of the existing repository (`github.com/<owner>/<repo>`, lower case) as its `repo`,
   each issue tracker's key gets `"*"`. While any adapter key has no scope, the log refuses a
   second active repository. Generate the new repository's adapter key and register it in the
   same `project.policy_set`, scoped to the new repo key.
3. **List the repository**: a steward-signed `project.repo_set{repo, default_branch, state: active}`.
   Build it with MCP `draft` (`tool` `project.repo_set`, `args` `{content}`) and sign it with
   `sharedcontext-steward sign --draft` (§10).
4. **Correct the flagged changes** that belong to the new repository: a steward-signed
   `node.updated{patch: {repo}}` naming the change's pull-request repository (MCP `draft` with
   `tool` `node.updated`, `args` `{content, node}`). Re-run the check; `repo_flags` drops by one
   per correction.
5. **Add the config entry**: `adapters.github` becomes a list, the existing repository first (it
   keeps the lane name `github`, its checkpoint and its parked list), then one entry per new
   repository with its own `adapter_key_*` (the token may be the same installation's). Restart.

Rules:
- Two entries for one repository are refused at load; two entries sharing one key are refused at
  start (`KeyRole`).
- `ops/adapter-<lane>.repo` records each lane's repository. A lane whose entry now names another
  repository (a reordered list) is held, not run on the wrong checkpoint: put the entry back in
  its place, or remove `ops/adapter-<lane>.*` to replay that lane from the start.
- **Repository ids.** With the join keys on (contract `sharedcontext/1.3`, policy
  `join_keys.enabled`), an entry may name the code host's repository id (`repo_id`), and a new
  repository is listed with the same id (`project.repo_set{repo: {…, repo_id}}`). A repository
  already listed without a `repo_id` keeps none (the log refuses adding one, the id is fixed at
  listing): to bind it, list it again under its current key with the id and archive the old entry,
  or leave the entry's `repo_id` out and it is checked by key only. An entry whose `repo_id` is
  not the listed one fails the start, with both ids in the error; a listing that changes after the
  start holds the lane, with the reason in its component.

**Check:** `/readyz` 200 with one component per entry (`github`, then `github~<owner>~<repo>`). A
lane whose repository the project does not list, or whose key the registry scopes to another
repository (or does not scope while two repositories are active), reports why in its component
and fails readiness until steps 2 and 3 are done.

## 7. Storage and backups

### 7.1 The data directory

| Path | What | Backed up |
|---|---|---|
| `<data_dir>/store/` | the store: the log, its indexes and derived state | by shipping (§7.2) |
| `<data_dir>/ops/` | checkpoints (`adapter-<lane>`), retry and parked lists (`adapter-<lane>.retry`, `.parked`), each lane's repository (`adapter-<lane>.repo`), the directory loop's `directory.pending` and `directory.state` | no: checkpoints only replay, parked nodes park again |
| `<data_dir>/store.restoring` | a restore in progress (§7.3) | |
| `<data_dir>/store.restore-failed-<ms>` | a restore whose check failed, kept for examination | |

The storage engine's own files are never copied: they are private and rotated by background
threads. Shipping is the only backup.

### 7.2 Shipping

With `ship.enabled`, every `ship.interval_s` (10 s) the shipper writes the events since its
checkpoint to `<prefix>` (default `tenants/<tenant>/log`):
- `seg-<first>-<last>.evlog.gz`: the events, framed and gzipped;
- `seg-<first>-<last>.json`: its manifest, with the digest and the policy digest;
- `CHECKPOINT`: the last shipped seq, for operators (the manifests are the truth);
- `policy-<hex>.json`: the store's policy document, once per digest.

Format details: [store.md](../crates/sharedcontext/docs/store/store.md) §7.

- **Acks are local.** An append is acked after the local fsync; a failed ship never refuses one.
- **A planned stop loses nothing.** On SIGTERM, after the writers stop, one last ship runs, bounded
  by `ship.last_ship_timeout_s` (25 s). On a timeout the service logs the checkpoint, the head and
  what stayed unshipped (`last_ship`, `error: timed_out`) and closes anyway: record that gap.
- **RPO** after a SIGKILL or a lost volume: one `ship.interval_s`. **RTO**: the restore, about
  35 s per million events on 2 vCPU, plus the start.
- **Credentials** come only from the named variables. Under `production` the endpoint is
  `https://` with a host name (`NotHttps`); under `test` it must be a loopback address
  (`NonLoopbackShip`).
- **Never point two live stores at one prefix.**
- **Lag** shows on `/readyz` as `degraded.shipper` when the last good ship is older than
  3 × `ship.interval_s` (§14.3); there is no metric for it.

### 7.3 Restore

`sharedcontext-service --restore --config <file> [--accept-policy sha256:<hex>]`, with the service
stopped:
1. it restores from the configured `ship` target into `<data_dir>/store.restoring`, removing a
   leftover staging directory from an interrupted restore first (`restore_staging_removed`);
2. every event is admitted again through the log's full validation, signatures included;
3. it records the shipped policy as the store's;
4. it runs the store's own check, and only when it passes renames the staging directory to
   `<data_dir>/store`;
5. it prints `restored from <prefix>: head <h>, last manifest last_seq <s>, policy <digest>, check ok`
   and exits 0, or exits non-zero on any failure.

A failed check keeps the attempt as `store.restore-failed-<ms>`. It reads the `ship` section even
when `enabled` is false. `ops/` is not restored.

| Refusal | Meaning |
|---|---|
| `NoShipSection` | the config has no `ship` section |
| `TargetNotEmpty` | `<data_dir>/store` exists and is not empty. It is never overwritten: move it aside first |
| `TargetUnreadable` | `<data_dir>/store` cannot be read, so it may hold a store |
| `PolicyNotAccepted` | the shipped policy is not the config's. The bucket is not a trust root: verify the shipped digest against the one you recorded (§4.6), then point `policy_file` at that document (`policy-<hex>.json` from the prefix) |
| `PolicyPinMismatch`, `BadPolicyPin` | the `--accept-policy` pin is not the shipped digest, or not `sha256:<64 lowercase hex>` |
| `Check` | the restored store failed its check; the attempt is kept aside |

**Steps:**
1. **Stop the service** and wait until it has exited (SIGTERM; it ships once more).
2. **Move `store/` aside**, so it can still be examined: `mv <data_dir>/store <data_dir>/store.aside-$(date +%s)`.
   On a lost or too small volume, start from a new empty one instead.
3. **Restore:** `sharedcontext-service --restore --config service.json`.
4. **Check** with the policy the service runs under:
   `sharedcontext-store-check <data_dir>/store <last acked seq, or 0> --policy policy.json`
   prints one JSON line with `"pass":true` and exits 0 (§7.4).

   **Pass:** the restore exits 0, its `head` equals `last_seq`, and the check passes.
5. **If the policy differs** (a `PolicyNotAccepted` refusal, or a check exit of 3):
   1. Compare the shipped digest, named in the refusal, with the digest you recorded (§4.6). If
      they differ, stop: the bucket's policy is not the tenant's, and this needs investigation,
      not a workaround.
   2. If they match, point `policy_file` at that document and rerun. With the config holding the
      shipped document, the restore needs no pin.

   `--accept-policy` alone does not fix this under `production`: the restore records the shipped
   policy, but the check (exit 3) and the next start (`PolicyMismatch`) use the config's
   document. Add the pin only together with the config change, if the restore still refuses, and
   only with a verified digest.
6. **Start** the service. Check `/readyz` 200 and that its `head_seq` is at least the restored
   head.
7. **Record** the loss window (the last shipped seq against the last acked one, if known) and the
   timings. Delete the aside copy once it is no longer needed.

### 7.4 The store check

`sharedcontext-store-check <dir> <last-acked-seq> [--policy <file>]` opens a store that no process
has open, walks its integrity, re-folds the whole log and compares every derived artefact. It
prints one JSON line (`pass`, `recovered`, `verify`, `node_state_ok`, `policy_ok`, `repo_flags`, …).
- **The policy:** `--policy <file>`, else the one the store records, else the test policy (a store
  from before the store recorded its policy). Under another document the check fails on every
  event: `policy_ok: false`, exit 3.
- `<last-acked-seq>` reports a head below it as lost events. `0` checks integrity and the derived
  state only; pass a known last acked seq when you have one.
- **Exit codes:** 0 pass; 1 lost events, an integrity or derived-state failure; 2 could not open;
  3 policy mismatch.

### 7.5 Moving a store

`sharedcontext-service --ship-once --config <file>`, with the service stopped, opens the store
alone, ships the whole log from seq 1 to the configured target, prints
`shipped <n> segment(s) to <prefix>: head <h>, policy <digest>` and closes. Use it to move a store
to another host or bucket, or before decommissioning. A `local` target (`{"kind": "local", "dir"}`)
works for a migration or a laptop:

```bash
sharedcontext-service --ship-once --config service.json   # the service stopped: ship the whole log
sharedcontext-service --restore   --config other.json     # into an absent or empty <data_dir>/store
sharedcontext-store-check <data_dir>/store <last_seq> --policy policy.json
sharedcontext-service --config other.json                 # start
```

### 7.6 Test your restores

A restore that is never run is not a backup. Regularly (monthly, and once with the first deploy),
restore the live tenant's shipped log into a scratch data directory and check it, without
touching the live service:
1. **A scratch config**: a copy of the live one with another `data_dir`, `ship.enabled: false`
   (the test never ships into the live prefix), `listen` on loopback and no `auth` section. Give
   it a **read-only** object-store credential where the provider has one. The config load checks
   every variable it names, the system key's included, but `--restore` never reads the system
   key: give the scratch run a throwaway value, never the live key.
2. **Note the live head** first: `/readyz` `head_seq` and the prefix's last manifest. Wait one
   `ship.interval_s` after the last write you want the test to see.
3. **Restore and check** with the scratch config (§7.3 steps 3 and 4).
4. **Pass:** the restore exits 0 with `head` = `last_seq`, the policy digest is the recorded one
   (§4.6), the check prints `"pass":true` and exits 0, and the head is at least the live head
   minus what was written within the last ship interval. Anything else means the tenant has no
   tested backup until it is fixed.
5. **Record** the date, the version, both heads, the policy digest, the duration and the result;
   then delete the scratch directory.

### 7.7 Retention and archive

The service runs no archiver: every event stays in the hot store, and the volume is sized for the
whole log (§7.8). Two kinds of retention exist:
- **The idempotency window** (`store.idem_retention_days`, 30 days): how long a client id stays
  bound to its event. Expired entries are compacted by the sweeper, at most once an hour.
- **The archive tier** (the `retention` module, [retention.md](../crates/sharedcontext/docs/retention.md)):
  a library that moves the events of old, closed nodes out of the hot store into verified
  Parquet segments in an object store, while reads still find them. Nothing in the service
  schedules it, and the service opens the store without an archive source. A store that was
  archived therefore fails a rebuild on open (`seq gap on open`, naming the segment), which an
  upgrade that bumps the derived state's version requires (§8.1). Do not archive a store the
  service runs. The shipped log is not affected: by default only shipped events are archived, and
  a restore from the shipped log gives back a full, unarchived store.

### 7.8 Sizing

- About 1 KB per event on disk, indexes included. Give the volume at least twice the expected
  log: compaction needs headroom, and the engine may keep up to 512 MiB of journals not yet
  evicted.
- Memory does not grow with the log: the engine's caches and memtables are bounded by
  configuration (a 300 K-event store measured 144 MiB peak RSS).
- The open is O(meta) when the derived state is current: it reads no event. A rebuild (after a
  crash mid-rebuild or a version bump) streams the log once.
- Details: [store.md](../crates/sharedcontext/docs/store/store.md) §8 and §9.

## 8. Upgrades and rollback

### 8.1 Before an upgrade

Read the new version's change notes. Look for:
1. **A store format bump.** An older binary refuses a newer store at open, so a rollback becomes a
   restore with the old binary (§8.4).
2. **A derived-state version bump** (`NODE_STATE_VERSION`). The new binary rebuilds the derived
   state on open, once: the open takes longer, `/readyz` is 503 (`opening`) meanwhile, and liveness
   is unaffected. Nothing in the log is rewritten. A store that was archived cannot rebuild
   (§7.7).
3. **A fold change without a version bump.** Rebuild by restore before the store accepts writes:
   stop the old version, restore with the new binary (§7.3), then start it.
4. **A new storage-engine (fjall) version.** The crate carries a repro of a known shutdown hang,
   `cargo run --release -p sharedcontext --example store_fjall_drop_hang` (its header lists the
   modes); run it on your hardware if in doubt.
5. **A default-policy change.** It reaches a running tenant only through a steward's
   `project.policy_set`. Never edit the deployed `policy.json` (§14.2).

### 8.2 The upgrade

One version at a time:
1. Stop the old process (SIGTERM). It persists its checkpoints, ships once more and closes. Wait
   until it has exited.
2. Start the new binary on the same data directory and config.
3. Check:
   - the old process logged `last_ship` and `shutdown`;
   - the new one logged `store_open` and `start` (with its `version`);
   - `/readyz` is 200;
   - `sharedcontext_head_seq` continues from where it was.

### 8.3 Config changes

The service reads its config at start only: restart it after any change to `service.json`, the
policy file's location or a secret.

### 8.4 Rollback

- **Same store format:** stop, start the previous version.
- **Across a store format bump:** the old binary refuses the newer store at open with
  `Corrupt("store format \"<new>\", expected <old>")`; that is a rollback across a format bump,
  not a poisoned store. Stop, move `store/` aside, restore with the **old** binary (§7.3), then
  start it. The shipped segments carry the events, not the engine's files, so the old binary writes
  its own format, as long as it accepts every event in the log.
- **A store from before 0.2.0:** 0.2.0 and later refuse it at open with `store from before 0.2.0
  (format "…")` (`EarlierFormat`). It is not corrupt and cannot be migrated: start from an empty
  data directory and a new ship prefix.
- **A bad config:** a refused start is one `start_refused` line naming the refusal (§14.1); revert
  the change.

## 9. Monitoring

### 9.1 Endpoints and the `Host` rule

| Path | Answers | Use |
|---|---|---|
| `/healthz` | `200 {"status":"up"}` while the process serves HTTP | liveness |
| `/readyz` | `200` ready or degraded, `503` not ready; body `{"ready", "head_seq", "components", "degraded"?}` | readiness |
| `/metrics` | the Prometheus text format | the scraper |
| `/mcp` | the MCP tools | clients |
| `/webhooks/github` | GitHub's deliveries, with `adapters.github_webhook.enabled` | GitHub |

`/healthz`, `/readyz` and `/metrics` answer only a loopback or an **IP-literal** `Host` (probes
and scrapers dial an IP; a DNS-rebinding page always sends a name). `/mcp` and `/webhooks/github`
answer a loopback `Host` and the names in `http.allowed_hosts`. Any other `Host` gets
`403 {"error": "host not allowed"}`.

### 9.2 Readiness

- **Ready:** 200, every component `ok`.
- **Degraded:** 200 with a `degraded` object. A degraded state never stops work: acks are local,
  and a 503 on the only process would stop everything.
  - `shipper`: the last good ship is older than 3 × `ship.interval_s`, with `last_ok_ms`,
    `checkpoint`, `lag` in events and `error` (§14.3); the `shipper` component reads `degraded`;
  - `store`: the policy override is on (`{"policy", "given", "override": "report"}`, §14.2);
  - `<lane>.parked`: an adapter's parked nodes (§14.7);
  - `github_webhook.dropped`: dropped deliveries by reason (§6.5);
  - `directory`: the directory loop's drift or failure (§12).
- **Not ready:** 503 when a component is not `ok`:
  - `store`: `opening` (the open runs), `poisoned` (§14.4), or `head <n> on disk behind <m>`;
  - `sweeper`: no good pass within 2 × `claim.sweep_s` (`no pass yet`, `no pass for <ms> ms`,
    `last pass failed: …`);
  - an adapter lane whose last pass failed or that has a node in retry (§6.4);
  - an in-process part (a composing binary's) without a good tick within 3 of its periods.

  Liveness is `/healthz` only, so a 503 never restarts the process.

### 9.3 Metrics

`GET /metrics`, the Prometheus text format. Every series is labelled `tenant`, and carries counts,
ages and sizes only, never ids or ticket content.

| Series | Use |
|---|---|
| `sharedcontext_ready`, `sharedcontext_component_ready{component}` | `/readyz` as numbers |
| `sharedcontext_store_poisoned` | §14.4 |
| `sharedcontext_head_seq` | the log moves; compare after a restore or an upgrade |
| `sharedcontext_append_duration_seconds`, `sharedcontext_claim_duration_seconds` (histograms) | latency as callers see it: queue, validation and fsync |
| `sharedcontext_rejects_total{reason}` | events the log refused, by reason |
| `sharedcontext_sweeper_last_pass_age_seconds`, `sharedcontext_sweeper_expired_total`, `sharedcontext_sweeper_failures_total` | the sweeper |
| `sharedcontext_adapter_failures_total{adapter}`, `sharedcontext_adapter_retrying{adapter}`, `sharedcontext_adapter_parked{adapter}` | the projection loop (§14.7) |
| `sharedcontext_directory_drift`, `sharedcontext_directory_last_pass_age_seconds`, `sharedcontext_directory_drift_unchanged_passes`, `sharedcontext_directory_failures_total` | the directory loop (§12) |
| `sharedcontext_store_open_seconds`, `sharedcontext_store_open_replayed_events`, `sharedcontext_store_open_rebuilt` | the last open (§14.6) |
| `sharedcontext_fjall_journal_count`, `sharedcontext_fjall_journal_bytes`, `sharedcontext_fjall_sealed_memtables`, `sharedcontext_fjall_active_compactions`, `sharedcontext_fjall_outstanding_flushes` | the storage engine |
| `sharedcontext_mcp_auth_refused_total{reason}` | auth refusals, with an `auth` section (§5.4) |
| `sharedcontext_<section>_last_tick_age_seconds`, `sharedcontext_<section>_tick_failures_total` | an in-process part, named by its section |

The ship lag and the policy override have no series: watch `/readyz` `degraded.shipper` and
`degraded.store`.

### 9.4 Logs

One JSON object per line on stderr: `ts_ms`, `level`, `event`, `service`, `tenant`, then the
event's fields. A line never carries a key, a token or ticket content: counts, ids, digests and
error names only. Stdout keeps one line, `listening <addr>`.

| Event | When |
|---|---|
| `store_open` | the open: `head`, `replayed`, `events_read`, `nodes`, `rebuilt`, `open_ms`, the policy digest (`policy`) and `store_policy` (`matches`, `differs`, `not_recorded`) |
| `start`, `shutdown` | the process serves (`listen`, `head`, `version`) / has stopped |
| `start_refused` | a refused start: `error` (the refusal by name) and `message`; exit code 1 |
| `default_policy` | a start without a policy file (never in production) |
| `sweep` | the sweeper expired claims (`expired`, `seqs`), or failed |
| `ship` | a failed ship (`error`) |
| `last_ship` | the shutdown ship: its `checkpoint`, or its `error` (on a timeout with `head` and `unshipped`) |
| `restore_policy_accepted` | `--restore` accepted a pinned shipped policy |
| `restore_staging_removed` | `--restore` removed a staging directory an interrupted restore left |
| `adapter_pass` | a pass that appended, failed, parked or unparked: ids and counts, `error` (the pass's failure, else the first failed node's) and `errors` (node → cause, at most 20); a cause keeps a GitHub answer's status, call and message |
| `adapter_reconcile` | a reconcile that appended or failed, per lane |
| `github_webhook` | a delivery taken: `lane`, `github_event`, `delivery`, `appended`, `duplicates`, `rereads`, `ignored` |
| `github_webhook_dropped` | a delivery dropped, by `reason` (`bad_signature`, `not_listed`, `no_instance`, `id_mismatch`) |
| `github_webhook_failed` | a delivery answered `5xx` (`error` level) or `400` (`warn`): `signed`, `github_event`, `delivery`, `status`, `error`. Before the signature is verified the line carries no header value; after it, at most 64 characters of each, control characters replaced |
| `github_webhook_reread` | a failed re-read after a delivery (the next reconcile heals it) |
| `jwks_fetch` | a failed fetch of the issuer's keys: `error`, `cached_keys`, `retry_in_ms` |
| `directory_drift` | the directory loop's drift summary changed (§12) |

An in-process part of a composing binary logs its own events.

### 9.5 Alerts

[`crates/sharedcontext/deploy/vmrule.example.yaml`](../crates/sharedcontext/deploy/vmrule.example.yaml)
is an example rule set in the VictoriaMetrics operator's `VMRule` wrapper; its `groups` load as a
plain Prometheus rule file. Each rule keeps the `tenant` label, so alerts route by tenant. A test
checks that it names only series `/metrics` renders. The thresholds are first guesses.

| Alert | Fires on | See |
|---|---|---|
| `SharedcontextNotReady` | not ready for 5 min | §9.2, §14.4, §14.6 |
| `SharedcontextStorePoisoned` | a poisoned store | §14.4 |
| `SharedcontextAppendSlow` | append p99 over 250 ms for 10 min | the engine series, the volume's latency |
| `SharedcontextRejectSpike` | a sustained reject spike | `sharedcontext_rejects_total{reason}` |
| `SharedcontextAdapterParked` | parked nodes for 1 h | §14.7 |
| `SharedcontextDirectoryDrift` | drift unchanged over 3 passes | §12 |
| `SharedcontextSweeperStale` | no sweeper pass for 180 s | §9.2 |

Add your platform's own alert on the data volume's usage (for example over 85 %), and, until they
have series, watch `/readyz` for ship lag and the policy override.

## 10. The steward's tool

`sharedcontext-steward` runs on the steward's workstation with the steward's own key, from a
variable (`--key-env`) or a 0600 file (`--key-file`). The service never holds that key and never
signs these events. The parsed key is erased when dropped; the hex text it was read from and the
process's copy of the environment are not wiped, and stay in memory until the process exits (it
runs for one command).

```text
sharedcontext-steward pubkey          KEY
sharedcontext-steward project-created KEY --policy <policy.json> --policy-digest sha256:<hex>
                      --name <name> [--repo <host>/<owner>/<name>] [--default-branch <branch>]
                      [--repos <host>/<owner>/<name>[:<branch>],...] [--project pj_<ULID>] [SUBMIT]
sharedcontext-steward policy-set      KEY --policy <policy.json> --policy-ref sha256:<hex>
                      --project pj_<ULID> [--params <params.json>] [SUBMIT]
sharedcontext-steward sign            KEY --draft <file | -> [SUBMIT]

KEY    = --key-env <VAR> | --key-file <file, mode 0600>
SUBMIT = --submit http://127.0.0.1:<port>/mcp [--bearer-env <VAR>]
```

- **`pubkey`** prints the key's public key (x-only, 64 hex), for `--init-policy --steward`.
- **`project-created`** signs the tenant's first event, `project.created{name, repo?,
  default_branch?, repos?, policy_ref}` (§4.5).
  - Refused unless `--policy-digest` is the file's digest, and unless the key is the policy's
    `steward`.
  - The project id is a fresh `pj_<ULID>` unless `--project` names one (upper-cased; the first
    character at most `7`).
  - `--repos` lists the project's repositories, the first the primary, each with its own branch
    after `:`. It goes instead of `--repo` and `--default-branch`, names no repository twice, and
    lists two or more only when every adapter key in the policy has a `repo` scope. Each is
    checked before signing.
  - `policy_ref` in the event is the digest of the policy's registry (`actors`), not the whole
    document's digest that `--policy-digest` checks.
- **`policy-set`** signs a new registry version, `project.policy_set{policy_ref, actors, params?}`,
  effective from the event's seq + 1. Use it to register an agent (role `agent`, its sponsor as
  `owner`, the sponsor registered too), rotate a key (§13.2), or scope adapter keys (§6.6).
  - `--policy` is a copy of the tenant's policy whose `actors` is the whole new registry: it
    replaces the one in force; nothing else of the file is carried, and the deployed
    `policy.json` is not edited.
  - Refused unless `--policy-ref` is the digest of that registry (the event's `policy_ref`), and
    unless the key stays `steward` in it. Hand stewardship over in two steps: add the new steward,
    then retire the old key.
  - `--project` is the tenant's project id.
  - `--params params.json` adds the event's `params`: a JSON object of the fold params and policy
    sections a running tenant changes by steward event, effective from seq + 1, for example
    `{"default_lease_s": 1200}`, `{"node_attributes": {…}}` (with the policy's
    `node_fields.enabled`) or `{"directory_roles": {…}}` (with `org.directory_rules`).
    `{"creator_cancels_without_pr": true}` lets an agent cancel a change its own key created while
    the change has no pull request (off by default).
    `--policy-ref` is then the digest of `{actors, params}`; a wrong one is refused naming the
    right one, so a first run without the right digest shows it for review. Refused before
    signing: not an object, `{}`, a key repeated in one object, and `actors`, `policy_ref` or
    `effective_from_seq` in it. The log checks the sections it knows at submit (`invalid_value`)
    and ignores params it does not read.
  - With an `evaluator` section in the policy, the role `evaluator` is accepted in `actors`; the
    log checks its scope, owner and expiry.
  - The event's client id is `policy-set-<created_at>-<16 hex of the ref>`, so the same registry
    set again later is a new version, not a refused duplicate.
- **`sign`** signs the body an MCP `draft` returned (the whole result or its `unsigned`), for
  example a `gate_clear`, a `project.repo_set` or a `node.updated`. It refuses `project.created`
  and `project.policy_set` (use their commands, with their gates), a body with a field besides
  `pubkey`, `created_at`, `kind`, `tags` and `content`, and a body with more than one `w`, `j` or
  `c` tag.
- **`--submit`** takes only an `http://` URL on a loopback IP; without it the signed event is
  printed on stdout as one JSON line.
- **`--bearer-env <VAR>`** (with `--submit` only) names the variable holding the tool's service
  credential, sent as `Authorization: Bearer` on every `/mcp` request. It is needed under
  `production`; the credential's `auth.services` entry holds the steward's public key in `keys` and
  `submit` in `tools`. It is read from the environment only (a flag value would show in the process
  list and the shell history) and never printed. A value that is not visible ASCII is refused
  before anything is signed. A 401 says whether no bearer was sent or the one sent was refused.
- Every flag takes one value, once; an unknown, repeated or value-less flag is refused. A summary
  of what was signed (type, project, node, client id, content) goes to stderr before the event is
  printed or sent.
- No error quotes a file the tool reads (`--policy`, `--draft`, `--params`, the key file), nor a
  command-line value shaped like a key or token: any of them could be the key given in the wrong
  place. A parse error names the file, the line and the column only.
- If `store.past_skew_roles` ever includes `steward`, an event signed now and submitted later is
  refused once its `created_at` is more than `store.past_skew_s` old: sign again rather than hold a
  signed event.

## 11. The change feed

Off by default. With `"feed": {"changes": true}`, `/mcp` also serves the read-only tool
`changes(after, limit, kinds)`: one entry per event after a cursor, `{cursor, at, kind, subject,
ref}`, without the body (read it with `subscribe` or `state`). The cursor is the seq as a decimal
string; a reader is caught up when `next_cursor` equals `head_cursor`. It needs `tickets:read`,
like `subscribe`; a service credential lists `changes` in its `tools`. Turning it on or off is a
config change and a restart; the log is unchanged either way. `ticket-mcp --changes` serves it
over stdio.

**Check it**, from any machine that reaches `/mcp`, with a read token:
1. Call `changes` with no `after`, and keep its `head_cursor` `C`.
2. Make one ordinary write, and note its event id `E`.
3. Follow `changes` from `C` until `next_cursor` equals `head_cursor`, and compare each entry with
   `subscribe` from the same seq. `E` must be there, and an `after` that is not a cursor, or is past
   the head, must be refused (`cursor_invalid`, `cursor_ahead`).

## 12. The directory loop, the door and the window list

The directory loop keeps the log's people and agents in step with an identity service's directory
of members. A directory that serves the open contract `sharedcontext-directory/1`
([directory-http.md](../crates/sharedcontext/docs/directory-http.md)) is read by the core's
generic client with `directory.kind: "http"`, in any build:

```json
"directory": {
  "enabled": true,
  "kind": "http",
  "base_url": "https://id.example.org/sharedcontext-directory/v1",
  "org_id": "org_a",
  "token_file": "keys/directory.token",
  "page_size": 200,
  "max_pages": 1000,
  "member_read": true
}
```

Any other directory needs a binary that composes a directory client (`Composition::with_directory`;
[service.md](../crates/sharedcontext/docs/service.md), "What a binary composes"): without `kind`
the core binary refuses an enabled `directory` section at start (`DirectoryNotInBuild`).

**The loop.** Every `directory.interval_s` (60 s; the first pass one interval after start) it reads
the org's members, works out the `project.profile_set` drafts that would bring the log in step,
and hands them to the signer:
- **`hold`** (the default, and the only signer under `production`) signs nothing: the drafts wait in
  `ops/directory.pending`, each with its `event_type`, `content` and `client_id`, for the steward
  to sign. The steward's tool does not read that file yet; a steward can build each event with MCP
  `draft` (`tool` the `event_type`, `args` `{content, client_id}`) and sign it with
  `sharedcontext-steward sign --draft`. A `new_sponsor` draft is always the steward's.
- **Idempotent.** A draft's client id comes from the draft and the log state it was computed
  against. A draft the log refused is remembered in `ops/directory.state` and not sent again until
  that state changes.
- **Drift** never fails readiness: a directory outage must not stop the work log. The pass's
  summary (`drift`, `drafts`, `held`, `error`, `unmapped`, `unregistered`, `orphans`, …) shows under
  `degraded.directory`, in a `directory_drift` line when it changes, and in the
  `sharedcontext_directory_*` series. The example alert fires when the drift is unchanged over 3
  passes: sign or drop the pending drafts, and check the credential.
- Before `project.created` a pass reads nothing, except with `directory.door` (below).

**`member_read`** declares the credential a member-read credential, scoped to one org's member
listing; a composed client checks it at start (`directory.member_read: …` when it is not). The
generic `http` client cannot see a token's scope (the contract carries no credential kind): it
accepts any non-empty token, and `member_read` is then the operator's statement that the directory
scopes the token to the org's member listing. With
it the loop also reports registry person and steward keys that match no member (`orphans`), drafts
the role map's registry changes for a steward, and keeps the members view the door reads. Under
`production` the loop runs only with `member_read` (`DirectoryInProduction`).

**The door** (`directory.door: true`). It needs an enabled loop with `member_read` and an `auth`
section (refused at load otherwise). On `/mcp`, beside the signer binding (§5.2), every claim or
write whose signer the registry holds as `person` or `steward` is checked against the loop's
latest members view, whatever bearer carries it. Unless the view lists the key, unrevoked, for an
`active` member, the answer is `403 signer_not_caller` before the log sees the write (no reject
journal entry; counted in `sharedcontext_mcp_auth_refused_total{reason="signer_not_caller"}`).
Agents, `system` and adapters are not checked by it. What to expect:
- **The bound is one pass** after the directory's change; a resume lets the person through again at
  the next pass.
- **After a start**, until the loop's first good read, every person or steward write is refused.
  That includes a **new tenant**: the steward's key is `steward` from seq 1, so its
  `project.created` goes through the door. With the door on, a pass before `project.created` reads
  the members for the door alone, so the steward's bootstrap is refused until that first pass (one
  `interval_s` after start) and taken after it. A failed read shows in `degraded.directory.error`.
- **With the directory down** the door keeps checking against the last good view; the failing
  passes show in `degraded.directory.error`.
- **Outside the door:** a loopback request served without a bearer under `test`, and in-process
  callers such as the stdio `ticket-mcp`. People are not expected to write through either in
  production.
- A steward key the directory does not list (registered by hand at bootstrap for someone who is not
  a directory member) is refused too: check `orphans` in `degraded.directory` before turning the
  door on.

**The window list** (`directory.window_list: true`, needs `member_read`). Each pass lists, for every
registry person or steward key the directory does not list as active (paused, retired, revoked or
gone), the events that key signed from the last pass that saw it active to the log's stop (the
steward-signed profile event that pauses or retires it). The last pass that saw each key active is
kept in `ops/directory.state` (`active`), so a restart opens no gap; for a revoked key with no such
pass the window starts at its `revokedAt`, and with neither at the start of the log. A window may
hold up to one pass of events received before the change: a superset, never a gap. Each window
names every quorum its approvals entered; an approval in the window still counts. Where to read it:
- next to the key's draft in `ops/directory.pending` (`drafts[].window`), for the steward to review
  before signing;
- once the stop has landed and no draft is left, under `windows` in the same file, until the
  directory lists the key active again or a steward drops the key from the registry;
- in the pass report and, while the log lags the directory, as `windows` and `window_events` in
  `degraded.directory`.

At most 500 events are listed per window (`truncated: true`, with `total` counting them all). A
window is for review: reverse what needs reversing with the events that exist (`node.reopened`,
steward reversals); the service never reverses anything for a person.

**Turning them on or off** is a config change and a restart; neither changes the log, an event or
the MCP tools. With the window list off, the next pass drops the `active` marks from
`ops/directory.state`; turned on again, a window starts at the key's `revokedAt` or the start of
the log (a superset).

## 13. Keys and tenants

### 13.1 Registering an agent

An agent signs with its own key, registered with role `agent` and its sponsor (a registered person
or steward) as `owner`, through a steward's `policy-set` (§10). To let it write through `/mcp`,
also map its user id to its keys in `auth.agents` (exchanged tokens, §5.1), or give its component
a service credential whose `keys` hold them (§5.1). Until it is registered, its writes are refused
`unknown_actor`.

### 13.2 Rotating a key

- **The system key or an adapter key:**
  1. a steward's `project.policy_set` registers the new key (same role and owner);
  2. replace the secret the service reads;
  3. restart (§8.3);
  4. a later `project.policy_set` retires the old key.

  Never retire first: at start the service checks that its keys are in the registry in force.
- **The steward's key:** add the new steward with `policy-set`, then retire the old key with a
  second one, signed by the new key.
- **The object-store credential:** issue a new one, replace the secret, restart, then revoke the
  old one.
- **A service credential on `/mcp`:** generate a new one, put its digest in the entry, restart, and
  hand the component its new value.

### 13.3 Decommissioning a tenant

1. Retire the tenant's keys in the log first (a steward's `project.policy_set`).
2. Stop the service. The SIGTERM ships one last time: check that the last manifest's `last_seq`
   equals the last head (`--ship-once` ships the whole log if in doubt, §7.5).
3. Keep the shipped segments (`<prefix>`): they are the tenant's record.
4. Delete the data directory and the tenant's secrets.

## 14. Troubleshooting

### 14.1 A refused start

The service exits 1 with one `start_refused` line naming the refusal (`error`) and a message.
The refusals by group:

| Group | Refusals |
|---|---|
| the config file | `Read`, `UnknownField`, `Invalid` (a bad value: `listen` not `ip:port`, two `adapters.github` entries for one repository, a webhook with no GitHub entry to route to, `directory.door` without its prerequisites, …), `Format` |
| secrets | `SecretSource` (both or neither of a `*_file` / `*_env` pair), `SecretEnvMissing`, `SecretEnvInvalid`, `KeyFileMissing`, `KeyFileReadable`, `KeyFileInvalid` |
| the `test` profile | `NonLoopbackListen`, `NonLoopbackGithub`, `NonLoopbackDirectory`, `NonLoopbackShip`, `NonLoopbackIssuer`, `LiveTrackerApi` |
| the `production` profile | `NoPolicyInProduction`, `FakeInProduction`, `NotHttps` (also the `s3` endpoint, the issuer and the audience), `PastSkewOffInProduction`, `TrackerNotBuilt`, `DirectoryInProduction`, `AuthRequired` |
| what the build has | `PartNotInBuild`, `TrackerNotInBuild`, `DirectoryNotInBuild`, `ShipS3NotBuilt`, `DevSignerNotBuilt`, `DirectoryRoleNotBuilt` |
| sections | `AllowedHost`, `CorsNullOrigin`, `CorsWildcard`, `CorsNotLoopback`, `PastSkew`, `Ship`, `ShipEndpointUserinfo`, `Auth`, `AuthPlaintextSecret`, `DirectorySigner`, `DirectoryNewSponsor`, `TrackerConfig`, `Part` (an in-process part's own rules) |
| at start | `Listen` (the address cannot be bound), `Policy` (the policy document does not load), `Store` (the store does not open: `Corrupt`, a bad `idem_retention_days`, …), `PolicyMismatch`, `PolicyNotRecorded` (§14.2), `SystemKeyUnregistered`, `KeyRole` (§4.7) |

The message says what to change. A config error never quotes a value that could be a secret.

### 14.2 `PolicyMismatch` or `PolicyNotRecorded` at start

Under `production` the store refuses to open when the policy in force differs from the store's
record (`PolicyMismatch`, naming both digests), or when a store with events records none
(`PolicyNotRecorded`), before any derived state is touched. The reference is the digest you
recorded at the first start (§4.6), not the bucket and not the store: either may be what went
wrong.

1. **Compare** the two digests in the error with your record.
2. **The config's digest differs from the record:** `policy.json` was edited. Revert it. A real
   policy change is a steward-signed `project.policy_set` through `/mcp`, never a file edit. Never
   use step 3 for this case.
3. **The override, as a last resort.** `"store": {"on_policy_mismatch": "report"}` opens the store
   anyway. **With it on, the service checks every new event against the config's `policy.json`,
   which may have been edited and has not been verified, and not against the store's recorded
   policy.** That is exactly the risk the refusal exists for; the only signs of it are
   `degraded.store` on `/readyz` and `"store_policy": "differs"` (or `"not_recorded"`) in the
   `store_open` line. Use it only to keep a tenant running while the record is sorted out, and only
   when all of these hold:
   1. **Verified out of band first:** the config policy's digest (named in the error, or as `given`
      in `degraded.store`) equals your recorded digest. Compare the strings as the service prints
      them; `sha256sum policy.json` is not the digest. If they differ, do not turn the override on.
   2. **Recorded:** the tenant's steward approves it, and your records hold the digests compared,
      who approved, when it went on and when it comes off.
   3. **Bounded:** decide when it comes off before it goes on, for example within 24 hours, and
      take it off then even if the cause is not fixed. The service does not enforce a limit.
4. **Turn it off:** first make the store's record agree with the verified document by restoring the
   store (§7.3) from a shipped copy whose policy digest is the verified one (the restore records
   it); then remove `on_policy_mismatch` and restart. **Check:** `/readyz` 200 with no
   `degraded.store`, and `"store_policy": "matches"` in `store_open`.

### 14.3 Shipper lag

`/readyz` shows `degraded.shipper` (the lag in events, the last error). Acks continue; the exposure
grows with the lag.
1. Read `degraded.shipper.error` and the `ship` log lines (`ship failed: …`, by name, never a
   credential).
2. Check, in this order: the credential variables are set, and the credential is not expired or
   revoked; the bucket and the prefix exist; the network path from the service to the endpoint.
3. After a fix, the next ship sends everything since the checkpoint. A restart is needed only when
   a secret changed.

### 14.4 Poisoned store, or `Corrupt` on open

A failed commit (a full disk, an I/O error) poisons the store: every later write is refused,
`/readyz` is 503 with `store` `poisoned`, and `sharedcontext_store_poisoned` is 1. Nothing was acked
that is not on disk. A restart does not fix it. A `Corrupt` error on open (a seq gap, an id
mismatch, a frame that does not verify) means the directory is damaged. Either way, restore (§7.3)
into an emptied `store/`, and keep the old directory aside if it should be examined (on another
volume when space is short).

### 14.5 Disk pressure

Nothing removes events from the hot store (§7.7). When the volume fills: stop the service, provide
a larger empty volume, restore into it (§7.3) and start. A volume that can be grown in place can
simply be grown, with the service stopped if your platform requires it.

### 14.6 Not ready for a long time after start

`/readyz` 503 with `store` `opening`: a long open or a rebuild of the derived state (an upgrade with
a version bump, §8.1). Liveness is `/healthz`, so the process is not restarted. Wait for the
`store_open` line; `sharedcontext_store_open_seconds`, `_replayed_events` and `_rebuilt` tell the
story afterwards.

### 14.7 Parked adapter nodes

- `/readyz` lists `degraded.<lane>.parked`, and `sharedcontext_adapter_parked{adapter}` is above 0.
- The cause is in the `adapter_pass` line that parked the node (`errors.<node>`, and `error` for the
  first failed node) and in each failing `adapter_reconcile` line; the whole text is `last_error` in
  `ops/adapter-<lane>.parked`. Fix the cause; a newer event on the node, or the next reconcile
  (`adapters.reconcile_s`, 900 s by default), unparks it.
- **GitHub `403 on POST /repos/<o>/<r>/issues/<n>/comments: Resource not accessible by integration`**
  on change nodes: the App lacks **Pull requests: Read and write** ([github-adapter.md](github-adapter.md)
  §1). Change it in the App's settings (Permissions & events), then accept it on the installation:
  GitHub asks the installation's owner to review the request, and the installation keeps its old
  permissions until it is accepted. A token minted before that may carry the old permissions; the
  service mints a new one within 50 minutes (or at a restart), and the next reconcile after it
  writes the comments and unparks the nodes.
- A lane held with `was adapters.github reordered?`: §6.6.

### 14.8 Clients get 401 or 403

- **`403 {"error": "host not allowed"}`:** the `Host` is not loopback and not in
  `http.allowed_hosts`. Add the name the client uses (host names only: no port, scheme or
  wildcard), and restart.
- **`403 {"error": "origin not allowed"}`:** a browser `Origin` not in `cors.allowed_origins`.
- **`401`:** a missing or refused bearer; the `reason` in the body and
  `sharedcontext_mcp_auth_refused_total{reason}` say which (§5.4). `jwks_unavailable` points at the
  issuer's discovery or key set (see the `jwks_fetch` lines).
- **`403`** with `org`, `scope` or `signer_not_caller`: §5.2, and with `directory.door`, §12.

### 14.9 GitHub deliveries do not arrive

- GitHub's own delivery log for the App or hook shows the status each delivery got (§6.5).
- `404`: `adapters.github_webhook.enabled` is off. `403` with `host not allowed`: the delivery host
  is not in `http.allowed_hosts`. `401`: the secret differs from GitHub's.
- `202` with `dropped`: the repository is not listed by the project, has no entry, or its
  repository id differs (`degraded.github_webhook.dropped` counts them).
- A missed delivery is not lost work: the next reconcile finds what GitHub changed.

## 15. Command reference

| Command | What it does |
|---|---|
| `sharedcontext-service --config <file>` | run the service (§4.4) |
| `sharedcontext-service --init-policy <out> --steward <pubkey> --config <file>` | write a new tenant's policy (§4.2) |
| `sharedcontext-service --ship-once --config <file>` | ship the whole log, the service stopped (§7.5) |
| `sharedcontext-service --restore --config <file> [--accept-policy sha256:<hex>]` | restore into an absent or empty store (§7.3) |
| `sharedcontext-store-check <dir> <last-acked-seq> [--policy <file>]` | check a store (§7.4) |
| `sharedcontext-steward pubkey KEY` | print the steward's public key (§10) |
| `sharedcontext-steward project-created KEY --policy <file> --policy-digest sha256:<hex> --name <name> [--repo …] [--default-branch …] [--repos …] [--project pj_<ULID>] [SUBMIT]` | sign the tenant's first event (§4.5) |
| `sharedcontext-steward policy-set KEY --policy <file> --policy-ref sha256:<hex> --project pj_<ULID> [--params <file>] [SUBMIT]` | sign a new registry version (§10) |
| `sharedcontext-steward sign KEY --draft <file \| -> [SUBMIT]` | sign an MCP `draft` (§10) |
| `ticket-mcp [--data <dir>] [--policy <file>] [--changes] [--lineage] …` | the MCP tools over stdio on a local store (default: a temporary directory removed on exit) |
| `ticket-mcp --seed-demo --demo-agent` | the demo for a chat agent: five demo issues, and the server signs the agent's writes with a throwaway key |
| `ticket-mcp --agent-key <hex> \| --agent-seed <seed>` | an agent-side server: it signs `claim_next` and write tools called without `event` with this one agent key |
| `cargo build --release --locked -p sharedcontext --features s3 --bin sharedcontext-service --bin sharedcontext-store-check` | build the server binaries (§2.1) |
| `GET /healthz`, `/readyz`, `/metrics` | health, readiness, metrics (§9) |

`KEY` = `--key-env <VAR>` or `--key-file <0600 file>`; `SUBMIT` = `--submit <loopback url>
[--bearer-env <VAR>]`.
