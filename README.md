# sharedcontext

**A shared, signed record of work for people and agents.** Every change to a work item (epic,
issue, task, change, goal) is a signed event in an append-only log, and an item's state is a
deterministic fold over its events. Agents are first-class clients: they claim work with leases,
write notes and evidence, and cannot mark work done on their own. People and trackers such as
GitHub see the same record.

sharedcontext is a Rust library with a reference service and a stdio MCP server, and an npm
package (`@sharedcontext/sdk`) for JavaScript and TypeScript clients. The repository also keeps a
second, test-only fold in TypeScript (`tools-node/`) that CI checks byte for byte against the Rust
fold. It is dual-licensed under MIT and Apache-2.0.

## What it does

- **Signed event log.** Each event is a Nostr NIP-01 event (kind 7411, type tag `w`), signed with
  BIP-340 Schnorr keys and verifiable with any NIP-01 library. Content is canonical JSON with only
  the fields its type defines. Client ids make every write idempotent for 30 days (configurable).
  Who may sign what comes from an actor registry whose versions are themselves events.
- **Leases, not locks.** A claim is a lease with a holder, an intent and an expiry. Renewals,
  releases, handoffs and expiries are events. `ready` (the work can start) and `claimable` (ready
  and free) are derived. A release that needs a person's input blocks the item with a gate for a
  person to answer.
- **Atomic `claim_next`.** Many agents can ask for "the best ready item" at once, and each gets a
  different one. The service never signs a claim: callers sign their own.
- **Close on evidence.** An issue closes only as a system reaction to a qualifying run of an
  external evaluator, or by a steward override that is logged apart.
- **Goals.** Goal nodes (owner, horizon, weight, measures) are served by work through a
  many-to-many edge; progress and risk are derived, and `next()` ranks by severity, goal weight,
  how much an item unblocks, and age.
- **Policy as data.** Transitions, close rules, lease parameters and who may sign what live in a
  policy document (`crates/sharedcontext/policy/default-policy.json`), not in code. Every stored
  event records the hash of the policy version it was checked against.
- **Org model.** People and agents as directory members, each agent with one human sponsor; an
  agent never does what its sponsor may not. Budgets, scoped rules, enrolments and costs are in the
  log, and approvals are quorum gates. The directory is read through a two-call port and never
  written back.
- **Optional parts, each behind a policy switch:** an execution vocabulary (runs, decisions,
  attempts, lessons), join keys to an org and to code-host repository ids, estimates and custom
  attributes, context bundles with provenance, a change feed and a lineage read.
- **MCP surface.** The service serves the MCP tools over streamable HTTP at `/mcp`: signed writes
  (`submit`), `draft` shapes for clients that sign, reads (`next`, `context`, `state`,
  `subscribe`) and `claim_next`. `ticket-mcp` serves the same tools over stdio.
- **Store.** The log lives in [fjall](https://github.com/fjall-rs/fjall): group commit, an
  idempotency index, a rebuildable state cache, logical log shipping to a directory or an
  S3-compatible bucket, restore, and an archive tier for old, closed work.
- **GitHub sync.** Items project to GitHub issues, and PR and issue webhooks come back as signed
  events. Other trackers plug in behind the same interface.

## Quick start

You need Rust 1.90 or later (the crate's `rust-version`) and, for the TypeScript checks, Node 22.6 or later.

```sh
git clone https://github.com/cogniumhq/sharedcontext sharedcontext && cd sharedcontext
cargo build --release
cargo test --workspace --features sharedcontext/dev-tools
(cd tools-node && npm ci && npm test)       # the TypeScript fold, NIP-01 checks, contract check

./target/release/agent-loop                 # a scripted agent: starts ticket-mcp, drives it end to end
```

MCP clients show the server name as `ticket-mcp` for stdio and `sharedcontext-service` for HTTP.

`ticket-mcp` is the stdio MCP server: it reads JSON-RPC on stdin, so point an MCP client at it
rather than running it in a shell. For a demo with a chat agent, which holds no signing key:

```json
{"mcpServers": {"sharedcontext": {"command": "ticket-mcp", "args": ["--seed-demo", "--demo-agent"]}}}
```

`--seed-demo` loads a demo project of five issues signed with throwaway keys, and `--demo-agent`
gives the server the demo's throwaway agent key, so the agent's `claim_next`, `note` and `renew`
take one call each (closing still needs evidence). Without `--data <dir>` the store is a temporary
directory, removed when the server exits. Outside a demo, an agent signs its own writes: `draft`,
sign, send.

To run the service for a team, follow the [operator runbook](docs/runbook.md): build, configure,
create the first project, connect auth and GitHub, and set up backups.

## Run with Docker

Each release publishes the reference image, `ghcr.io/cogniumhq/sharedcontext`, for linux/amd64 and linux/arm64 (tags
`<version>` and `latest`; pin by digest in production). It holds the core's own service (the core
plus GitHub sync and the generic HTTP directory client, with the S3-compatible ship target),
`sharedcontext-store-check` and `ticket-mcp`, runs as user 10001, keeps its store in the `/data` volume and listens on port 7411.
The steward's tool is not in it: install it with `cargo install sharedcontext`. The
[Dockerfile](Dockerfile) builds the same image from this tree (`docker build -t sharedcontext:dev .`).

Inside a container the service listens off loopback, which only `profile: production` allows,
with a policy and an `auth` section (runbook §2.2, §4). In a directory `local/`, with the steward's
public key (`sharedcontext-steward pubkey --key-env <VAR>`, runbook §4.1):

```sh
export SC_SYSTEM_KEY=$(openssl rand -hex 32) SC_STEWARD_BEARER=$(openssl rand -hex 32)
mkdir -p local && cd local
cat > init.json <<'EOF'
{"format": "sharedcontext-service/1", "tenant": "trial", "data_dir": "/tmp/init",
 "system_key_env": "SC_SYSTEM_KEY", "listen": "127.0.0.1:7411"}
EOF
cat > service.json <<EOF
{"format": "sharedcontext-service/1", "profile": "production", "tenant": "trial",
 "data_dir": "/data", "policy_file": "policy.json", "system_key_env": "SC_SYSTEM_KEY",
 "listen": "0.0.0.0:7411",
 "auth": {"services": {"steward-tool": {"digest": "sha256:$(printf %s "$SC_STEWARD_BEARER" | sha256sum | cut -d' ' -f1)",
          "keys": ["<steward pubkey, 64 hex>"], "tools": ["submit", "draft", "state", "stats"]}}}}
EOF
# the tenant's policy, written by the image's own binary (runbook §4.2)
docker run --rm -u "$(id -u)" -e SC_SYSTEM_KEY -v "$PWD:/etc/sharedcontext" ghcr.io/cogniumhq/sharedcontext:0.4.1 \
    sharedcontext-service --init-policy /etc/sharedcontext/policy.json \
    --steward <steward pubkey, 64 hex> --config /etc/sharedcontext/init.json
# the service: read-only root, the config read-only, the store on a volume, secrets by name
docker run -d --name sharedcontext --read-only --tmpfs /tmp:size=64m -e SC_SYSTEM_KEY \
    -v "$PWD:/etc/sharedcontext:ro" -v sharedcontext-data:/data -p 127.0.0.1:7411:7411 \
    ghcr.io/cogniumhq/sharedcontext:0.4.1
curl -s http://127.0.0.1:7411/readyz
docker stop -t 60 sharedcontext      # SIGTERM: one last ship, then exit
```

Then create the first project with the steward's tool (runbook §4.5), against
`http://127.0.0.1:7411/mcp` with `--bearer-env SC_STEWARD_BEARER`.

## The crate

One crate, `sharedcontext`, with one module per part:

| Module | What | Feature |
|---|---|---|
| `signed` | the NIP-01 envelope, BIP-340 signatures, canonical content, the actor registry | always |
| `work` | payload types, the pure fold, the validating log with reactions and sweeper, policy and its rules | always |
| `directory` | the directory port (`members(org)`, `memberships(user)`) and the org-model rules; `directory::http`, the generic client of the open contract `sharedcontext-directory/1` ([contract](crates/sharedcontext/docs/directory-http.md)) | always; the client `directory-http` (on with `service`) |
| `store` | the fjall store, shipping and restore | `store` |
| `retention` | the archive tier (Parquet segments with `parquet`) | `retention` |
| `mcp` | the MCP tools over the store, and `ticket-mcp` | `mcp` |
| `github` | GitHub projection and the webhook intake | `github` |
| `service` | the tenant service, as a library a binary composes | `service` |

The default features are `service` and `parquet`. `s3` adds the S3-compatible ship target,
`conformance` the conformance suite, `directory-http` the generic HTTP directory client alone
(without the service), `dev-signer` a test-only signer, `dev-tools` the
development and benchmark binaries (fixture generator and checker, benchmarks, the store's crash,
latency and memory harnesses; only `sharedcontext-store-check` of the store tools builds without
it), and `test-util` the test-only API (the store's raw keyspaces, the verifiers that skip
signatures and the `for_tests` constructors, the `testkit` event generators, the fixture scenario
`work::fixture`, `ticket-mcp --insecure-spike` and `sharedcontext-store-check
--placeholder-signatures`). Each item behind `test-util` bypasses a check of the log: a service
never builds with it. The fixture's published throwaway keys and ids (`work::keys`) are not
test-only.

**Composing your own service.** The service is a library with three plug points: tracker
plug-ins (a tracker's section is `adapters.<name>`), a directory client (a directory that serves
`sharedcontext-directory/1` needs none: `directory.kind: "http"`), and a part that runs
in-process over the store with its own config section. Admission rules are policy, not code.
Build a `Composition`, pass it to `service::cli::run`, and run the conformance suite against
your binary in CI (`--features conformance`). See [the service docs](crates/sharedcontext/docs/service.md).

## JavaScript and TypeScript

The npm package `@sharedcontext/sdk` (in [`js/`](js/README.md)) is the contract for JavaScript and
TypeScript clients: the `sharedcontext/1` JSON Schemas with a validator, types for every event's
content and the MCP tools, canonical JSON, event templates and NIP-01 ids, the envelope check, and a
small client for the service's `/mcp`. Signing goes through a signer the caller provides; the
package holds no key. It has no runtime dependencies and runs on Node 20 and later, in browsers
and in Cloudflare Workers.

```sh
npm install @sharedcontext/sdk
```

Its tests run in this tree and check it against the Rust core: canonical JSON and event ids byte
for byte over the fixture log, the envelope check's answers, the validator's answers against the
contract check, and the constants and reason lists read from the crate's source.

## Repository layout

| Path | What |
|---|---|
| `crates/sharedcontext/` | the crate: `src/` (one folder per module), `src/bin/` (the binaries), `tests/` (one folder per module), `docs/`, `fixtures/` (the signed fixture set), `policy/` (the default policy) |
| `crates/agent-loop/` | a scripted signing client that drives `ticket-mcp` |
| `crates/sharedcontext-scale/` | a load harness for the store |
| `tools-node/` | a second fold in TypeScript (byte-equal to the Rust fold), third-party NIP-01 verification with nostr-tools, and the contract check |
| `tools-node/contracts/sharedcontext-1/` | the JSON Schemas of the work contract `sharedcontext/1` |
| `js/` | the npm package `@sharedcontext/sdk` (TypeScript, built with `tsc`; its schemas are copies of the contract's, checked byte for byte in CI) |
| `crates/sharedcontext/contracts/sharedcontext-directory-1/` | the JSON Schemas of the directory contract `sharedcontext-directory/1` |
| `Dockerfile`, `.github/ci/reference-image.sh` | the reference image and its smoke check |
| `docs/` | the design, the operator runbook and the GitHub adapter |

## Documentation

- [Design](docs/design.md): the shape, the envelope, the fold and its rules, close, leases,
  roles, the store, the tools, adapters, the org model and the service, as built.
- [Operator runbook](docs/runbook.md): install, configure, first start, auth, GitHub, storage and
  backups, upgrades, monitoring, troubleshooting.
- [The service](crates/sharedcontext/docs/service.md): config, profiles, refusals, plug points.
- [The store](crates/sharedcontext/docs/store/store.md) and [retention](crates/sharedcontext/docs/retention.md).
- [The GitHub adapter](docs/github-adapter.md).
- [The directory contract](crates/sharedcontext/docs/directory-http.md).
- [The fixture set](crates/sharedcontext/fixtures/README.md).
- [The contract](tools-node/contracts/sharedcontext-1/README.md).

## Contributing, security, conduct

Contributions are welcome under the Developer Certificate of Origin; see
[CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately as described in
[SECURITY.md](SECURITY.md). Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state otherwise, any
contribution intentionally submitted for inclusion in this project by you, as defined in the
Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

Maintained by Cognium.
