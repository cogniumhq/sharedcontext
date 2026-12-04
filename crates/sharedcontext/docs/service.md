# sharedcontext::service

The store-backed ticket service: one process per tenant that alone opens the tenant's fjall store
and serves the MCP tools over streamable HTTP at `/mcp`, runs the sweeper, answers `/healthz` and
`/readyz`, and runs the projection loop to the trackers. A binary that composes it may run a part
in its process over the store (module `part`), for example an execution gateway. Under the default
`test` profile it binds loopback only and talks to fakes or a loopback GitHub only; the
`production` profile (below) lifts that. How to run it: the [runbook](../../../docs/runbook.md).

```sh
sharedcontext-service --config service.json      # prints `listening <addr>` once /mcp is served
```

The config file is one JSON document, `format: "sharedcontext-service/1"` (`src/service/config.rs`).
It holds no secret: every key is a path to a file of mode 0600, resolved against the config file's
directory, or the name of an environment variable. The policy is its own document, `policy_file`.

## First tenant

The built-in default policy (`policy/default-policy.json`, used when the config has no
`policy_file`) registers the **public test fixture's keys**, whose secrets anyone can derive. It is
for tests and demos. A tenant has its own keys, so it needs its own policy document before the
service starts: at start the service checks that every key it holds has its role in the registry
in force, and the tenant's system key is in no registry yet.

1. **Keys.** Generate the tenant's keys, each a 32-byte Schnorr secret in hex, in its own file of
   mode 0600: the system key (`system_key_file`) and one key per enabled adapter
   (`adapter_key_file`). The tenant's first steward is a person who holds their own key: the
   service only needs the steward's **public** key.
2. **Config.** Write `service.json` without `policy_file`, naming those key files.
3. **Policy.** Write the tenant's policy from the config:

   ```sh
   sharedcontext-service --init-policy policy.json --steward <steward pubkey, 64 hex> --config service.json
   ```

   It is the default policy with `actors` replaced by the steward (`steward`), the system key
   (`system`, owned by the steward) and each enabled adapter's key (`adapter`, owned by the
   steward), read from the config's key files. It refuses to overwrite a file: once the tenant is
   running, its registry changes through a steward-signed `project.policy_set`, not this file.
   Hosted agents are not written: an agent has a sponsor and is enrolled through the log
   (`actor.enrolled`) or a later `project.policy_set` (`sharedcontext-steward policy-set`,
   [runbook](../../../docs/runbook.md) §10). With an in-process part that holds agent keys (an
   execution gateway's hosted agents, say), though, the start checks each of those keys too,
   before the log can enrol anyone: add each one to `actors` with role `agent` and its sponsor's
   key as `owner` (the sponsor registered too) before the first start, or it fails with
   `bootstrap: hosted key … has role None …`. A part that reads its agents from a directory may
   mark a key as checked only once the registry knows it (`HeldKey::only_if_registered`).
4. **Point the config at it:** `"policy_file": "policy.json"`.
5. **Start** the service. On an empty `data_dir` the store has no project: the steward signs
   `project.created` with their own key (`sharedcontext-steward project-created`, with
   `--policy-digest` the digest step 3 printed; [runbook](../../../docs/runbook.md) §4.5) and
   sends it to `/mcp` `submit`, then any `project.policy_set` (for example with the fold params
   and policy sections a running tenant changes: `sharedcontext-steward policy-set --params`,
   runbook §10). The service never signs these.

**If the start fails** with `bootstrap: the system key … is not registered` (or `… is not in the
registry in force`), the policy in force does not know the tenant's system key. The message says which case it is: no `policy_file` (the
default policy is in force; run step 3), a `policy_file` without the key (add it to `actors` with
role `system`, or rewrite the file with step 3), or a running tenant whose latest
`project.policy_set` dropped it (a steward registers it again). A key with the **wrong** role is
`bootstrap: system key … has role …`. A start without `policy_file` prints a warning on stderr.

## What a binary composes

A binary composes the service from the library and runs the shared command line,
[`cli::run`](../src/service/cli.rs), with its
`Composition` (built with `Composition::new()` and `with_trackers`, `with_directory`, `with_part`).
It has three plug points; admission rules are the core's own policy, and no plug point adds HTTP
routes:

- **Trackers** (below).
- **An in-process part** (`part::Part`): it reads its own top-level section of the config, named
  by `Part::section`, and runs over the store at fixed points of the start (its keys checked with
  the service's own, its first tick before the first sweep and `/mcp`, its stop before the last
  ship). Its section's `*_file` paths resolve against the config's directory, its refusals are
  `Part { section, message }`, and `/readyz` and `/metrics` report it under its section's name
  (`<section>_last_tick_age_seconds`, `<section>_tick_failures_total`). A top-level key that no
  part of the build reads, a mistyped one included, is refused (`PartNotInBuild`). An execution
  gateway, for example, is a part with its own section.
- **The directory client** (`directory::DirectoryClient`): it reads the `directory` section's
  members for the directory → log loop, and vouches that a `member_read` credential is scoped to one
  org's member listing. With none, a section with `kind: "http"` is read by the core's generic
  client of the open contract `sharedcontext-directory/1` (`directory::HttpClient`,
  [directory-http.md](directory-http.md)), and any other enabled `directory` section is refused at
  the start (`DirectoryNotInBuild`). A composed client must honour `kind: "http"` too: build it with
  `directory::http_directory`. `directory::Fixed` hands out a given directory (a static one, or a fake
  in tests).

This crate's own binary composes nothing. Another binary may compose, for example, tracker
plug-ins for its issue trackers, a client for its identity service's directory, and an execution
gateway as its part.

**The conformance suite** (feature `conformance`, module `conformance`): what every
binary composed from this library shows, run by each composer's CI against its own `Composition`
(`cargo test -p <composer> --features conformance`): the contract's tools a default deployment
serves; the committed fixture log replayed into its store, served with the same node views as
`fixtures/expected-state.json` (its first sweep expires the lapsed claims and nothing else); and a
write through `/mcp` served at the next seq. This crate runs it with no composition; a composing
crate runs it with its own.

### Trackers as plug-ins

GitHub is the core's own tracker. Any other is a plug-in the binary that composes the service
registers (module `trackers`), and its section is `adapters.<name>`, under the plug-in's name. The core names no other tracker:
any key of `adapters` that is not one of its own fields is a tracker section. A name is 1 to 32
of `a-z`, `0-9`, `_` and `-`, starting with a letter and not starting with `github`; any other
key is refused at parse (`UnknownField`), and never quoted, since it could be a secret pasted
in the wrong place. A part's section name is 1 to 32 of `a-z`, `0-9` and `_`, starting with a
letter, under the same rule.

A plug-in checks its section's `config` at load, builds its lane once the log has a project,
projects one human-level node, and may reconcile. The projection loop keeps the checkpoints,
retries, parking, health and log lines for every lane alike; tracker lanes run after the GitHub
lanes, in name order. With no plug-in for it, an enabled section is refused (`TrackerNotInBuild`);
a disabled one is ignored.

## Production profile

`"profile": "production"` (default `test`) lifts the `test` profile's refusal of live endpoints
and of a non-loopback `listen`, and refuses instead, each by name:

| Refusal | Why |
|---|---|
| `NoPolicyInProduction` | no `policy_file` / `policy_env`: the built-in policy registers the public fixture keys |
| `FakeInProduction` | a fake tracker (a part may refuse its own fakes the same way) |
| `NotHttps` | an outside URL (GitHub, a tracker's endpoint in its `config`, the directory, the `s3` ship endpoint) that is not `https://` with a host name |
| `PastSkewOffInProduction` | `store.past_skew_s: null`: the past bound on `created_at` cannot be switched off in production |
| `Part { section, message }` | the part's own production rules for its section (an execution gateway might refuse a local signer, say) |
| `TrackerNotBuilt` | a live tracker whose plug-in has no live client (`TrackerPlugin::live`) |
| `DirectoryInProduction` | an enabled directory loop without `member_read`: in production the loop runs only with an org-scoped member-read credential, and only with the `hold` signer |
| `PolicyMismatch`, `PolicyNotRecorded` (at start) | the policy differs from the store's record, or a store with events records none; `"store": {"on_policy_mismatch": "report"}` overrides it and shows it under `/readyz` `degraded.store` |

Under `test` the `s3` ship endpoint must be a loopback address (`NonLoopbackShip`), and
`past_skew_s` may be `null`.

In every profile, `directory.signer.kind` `directory_role` is refused (`DirectoryRoleNotBuilt`),
and the default build refuses a part's section such as `worker` (`PartNotInBuild`) and a
`steward_key_file` signer (`DevSignerNotBuilt`) (`tests/service/default_build.rs`, its own CI
step).

**Secrets**: every `*_file` field has an `*_env` twin naming an environment variable
(`system_key_env`, `policy_env`, `token_env`, `private_key_env`, `adapter_key_env`, `secret_env`,
`credential_env`, `key_env`; a part's section may have its own), for a secret the runtime puts in
the environment. Exactly one of the two; a variable must be set and not empty; a value is never
printed.

**`Host`**: `/mcp` answers a loopback `Host` and the names in `"http": {"allowed_hosts":
[...]}` (host names only); `/healthz`, `/readyz` and `/metrics` answer a loopback or IP-literal `Host`
(probes and scrapers dial an IP); any other `Host` gets 403.

## MCP auth

`src/service/auth.rs`. Signatures already authenticate writes; auth on `/mcp` decides who may
**read** a tenant's tickets and whose **writes are taken at all**. It never stands in for a
signature: an authenticated caller's unsigned or wrongly signed write is refused by the log as
before. The service holds no credential for the directory.

```json
"auth": {
  "issuer": "https://id.example.org",
  "audience": "https://tickets.example.org/mcp",
  "org": "org_…",
  "jwks_cache_s": 300,
  "agents": {"usr_…": ["<agent pubkey, 64 hex>"]},
  "services": {
    "bridge": {"digest": "sha256:<64 hex>", "tools": ["subscribe", "stats"]},
    "steward-tool": {"digest": "sha256:<64 hex>", "keys": ["<pubkey>"], "tools": ["submit", "stats"]}
  }
}
```

**Two kinds of bearer** (`Authorization: Bearer …`):

- **An exchanged token** from the identity service (an RFC 8693 token exchange: an agent acting
  for a user), when `issuer`, `audience`
  and `org` are set (all three or none): RS256 only, verified against the issuer's JWKS
  (`<issuer>/.well-known/openid-configuration` → `jwks_uri`, on the issuer's origin; no
  credential). `iss` = `issuer`, `aud` = `audience` (this tenant's `/mcp` URI), both compared
  exactly, `exp` with at most 30 s skew and at most 600 s (+ skew) ahead (an `iat`/`nbf` more
  than 30 s ahead is refused too), `sub`, `jti`, `act.sub` present and ≠ `sub`; the org claim
  ≠ `auth.org` → 403 (the claim is `org`, or the one `auth.org_claim` names, so that any identity
  service behind the issuer can carry it); a `crit` header is refused. The keys are cached `jwks_cache_s` (default 300).
  One fetch runs at a time, never under a lock: a cached `kid` is answered at once, a stale set
  refreshing in the background; an unknown `kid` waits for at most one fetch, at most 2 s. A
  fetch starts at most once a second after the last one completed, backing off to 30 s after
  failures; a failed refetch keeps the keys already fetched, for at most 24 h past
  `jwks_cache_s`. A `kid` listed twice keeps both keys. A raw directory key (a bearer that starts with one of
  `raw_key_prefixes`, none by default) is refused as `raw_key`.
- **A service credential** per component of the tenant (a worker, a chat bridge, a webhook
  relay): a random secret the component reads from its own secret store, which this config
  holds only as `"digest": "sha256:<hex>"` (`printf %s "$credential" | sha256sum`). The digest is
  unsalted SHA-256, adequate only for a high-entropy random secret: generate each credential
  from at least 32 random bytes (`openssl rand -hex 32`), never a chosen password.

A missing or failing bearer is `401` with `WWW-Authenticate: Bearer`; a token for another org, a
tool outside the caller's scope or a write the caller may not sign is `403`. The JSON body says
`reason`; the token is never echoed or logged (only refusal counts are kept).

**Scopes as tool sets**: `tickets:read` (`next`, `ready`, `context`, `subscribe`, `state`,
`stats`, `draft`, and, when served, `changes`, `lineage`, `claim_state`, `run_events`), `tickets:claim` (`claim`, `claim_next`, `renew`, `release`),
`tickets:write` (`submit`, `close` and the other write tools), from the token's `scope`. A service
credential lists its `tools`. `emit` and `advance_time` are in no scope.

**Signer binding**: a call of a claim or write tool is taken only when every key it
names (the `event`'s `pubkey`, the `pubkey` and `actor` arguments) is one of the caller's keys and
in the log's registry in force; otherwise `403 signer_not_caller`, before the log sees it, so it
leaves no reject journal entry. `claim_next` (and `claim` without `event` and `node`) must name
its claimant's `pubkey`. An agent's keys are `agents[act.sub]` (a static map; an agent not listed
may read but not write); a service's are its `keys`.

**Loopback**: under `profile: test`, a request from a loopback peer with no
`Authorization` header is served unchecked, as before; one with a header is checked. Under
`production` every `/mcp` request needs a bearer, loopback included. A CORS preflight needs none.

**Pause**: no introspection; a paused agent keeps reads for at most one token lifetime
(600 s by default), and the signer that holds its key refuses its writes at once.

| Refusal at load | Why |
|---|---|
| `AuthRequired` | `production` with a `listen` off loopback and no `auth` section |
| `NotHttps` (`auth.issuer`, `auth.audience`) | under `production`, not `https://` with a host name |
| `NonLoopbackIssuer` | under `test`, an issuer that is not a loopback URL |
| `AuthPlaintextSecret` | a service entry with a `secret`, or a `digest` that is not `sha256:<64 lowercase hex>` (the value is never quoted) |
| `Auth` | `issuer`/`audience`/`org` not all three or none; an empty `org`; `jwks_cache_s` not 1..=86400; a key that is not 64 lowercase hex; a service with no tools, a tool outside the work contract, or a digest shared with another service; `agents` without an issuer; a section that accepts no caller; an `org_claim` without an issuer, or that is not 1 to 64 printable characters or names a claim the other checks read (`iss`, `aud`, `exp`, `iat`, `nbf`, `sub`, `jti`, `act`, `scope`) |

Metrics: `sharedcontext_mcp_auth_refused_total{reason}`, rendered once auth is configured.
Reasons: `missing`, `malformed`, `raw_key`, `unknown_credential`, `alg`, `crit`, `unknown_kid`,
`jwks_unavailable`, `signature`, `issuer`, `audience`, `expired`, `lifetime`, `not_yet_valid`,
`claims`, `no_actor` (401); `org`, `scope`, `signer_not_caller` (403); `body` (a body auth cannot
read, 400; over 8 MiB, 413).

**A public route** to `/mcp`: a TLS-terminating proxy that routes only the exact path `/mcp` on
one public host, that host in `http.allowed_hosts`, and `auth.audience` = `https://<host>/mcp`
([runbook](../../../docs/runbook.md) §5.6).

## The past bound on `created_at`

Two settings in the `store` section bound how old an event's `created_at` may be when it reaches
the log:

| Setting | Default | Meaning |
|---|---|---|
| `past_skew_s` | `900` (`sharedcontext::signed::PAST_SKEW_S`) | seconds; an event of a covered role whose `created_at` is earlier than its receipt minus this is refused `past_timestamp` (the edge itself is accepted). `null`: no past bound (`test` only) |
| `past_skew_roles` | `["agent"]` (`sharedcontext::signed::PAST_SKEW_ROLES`) | the registry roles the bound covers, by the key's role in force at the event's seq; each one of `agent`, `person`, `steward`, `system`, `adapter` |

```json
"store": {"past_skew_s": 900, "past_skew_roles": ["agent"]}
```

The service turns the bound on with these defaults in **every profile**, `production` included.
Only a `test` config that sets `past_skew_s` to `null` runs without it; `production` refuses
`null` at load (`PastSkewOffInProduction`). The library, `StoreConfig`, has no bound unless given one. A bound with `past_skew_s` 0, an empty `past_skew_roles` or an unknown
role is refused at load (`ConfigError::PastSkew`) and at store open; with `past_skew_s` `null` the
roles are not read. The bound decides admission only (`/mcp` `submit`, the write tools, an
in-process part): a restore from shipped segments and the cache rebuild at open do not re-decide it, so a
log written without the bound or under another value still opens. The refusal's detail carries
`created_at`, `received_at`, `past_skew_s`, `role` and a hint: sign the event again with a current
`created_at` (the client id may stay).

## Observability

No traces yet.

- **Logs:** one JSON object per line on stderr (`src/service/log.rs`): `ts_ms`, `level`, `event`,
  `service`, `tenant`, then the event's fields. Events: `store_open` (head, replayed, rebuilt,
  open time, the policy digest and how it relates to the store's record), `start`, `shutdown`,
  `start_refused` (the refusal by name, exit code 1), `sweep` (expired claims), `adapter_pass`
  (a pass that appended, failed, parked or unparked), `directory_drift` (when the drift summary
  changes), `default_policy`, `ship` (a failed ship), `last_ship` (the shutdown ship's checkpoint,
  or its failure or timeout with the unshipped count), `restore_policy_accepted`,
  `restore_staging_removed`; an in-process part logs its own (the full list:
  [runbook](../../../docs/runbook.md) §9.4). Counts, ids, digests and error names only: never a
  key, a token or ticket content. Stdout keeps `listening <addr>`.
- **Metrics:** `GET /metrics`, the Prometheus text format (`src/service/metrics.rs` lists the series),
  every series labelled `tenant`. Same `Host` rule as `/readyz`.
- **Alerts:** an example `VMRule`, [`deploy/vmrule.example.yaml`](../deploy/vmrule.example.yaml)
  (its groups load as a plain Prometheus rule file); a test checks it names only series `/metrics`
  renders.

## The image

The repository's [Dockerfile](../../../Dockerfile) builds the reference image (the service with
GitHub sync and `s3`, `sharedcontext-store-check` and `ticket-mcp`), which each release publishes
as `ghcr.io/cogniumhq/sharedcontext` (README, "Run with Docker"). The service needs no particular image, though. The
[runbook](../../../docs/runbook.md) §2.2 says what any image needs and gives a minimal Dockerfile: `sharedcontext-service` built with the `s3` feature (never
`dev-signer`) and `sharedcontext-store-check` beside it, glibc and the CA roots, a fixed non-root
user that owns `/data` (a volume), port `7411`, `STOPSIGNAL SIGTERM`, no entrypoint (the default
command is `sharedcontext-service --config /etc/sharedcontext/service.json`), and no secret at
build time or in the image. The steward's tool is not in it: it runs on the steward's
workstation.

## Tests

`cargo test -p sharedcontext --lib --test 'service_*'` (and `--features dev-signer` for the steward
key file signer): the service's scenarios (`tests/service/`; `projection.rs` drives GitHub and a
stub tracker plug-in through the loop's checkpoints, retries and parking), the first-tenant
bootstrap (`tenant.rs`), the CORS allow-list (`tests/service/cors.rs`) and MCP auth
(`tests/service/auth.rs`: RSA keys generated per run, tokens signed there, a local JWKS injected
or served by a loopback mock). The tests use the fixture's keys and the default policy unless they
say otherwise. The tests that need a composed binary (an end-to-end run, an in-process part, live
tracker plug-ins against their fakes, a directory client, the composed binary's refusals) run in
the composing crate, with the conformance suite (`--features conformance`).
