# sharedcontext

**A shared, signed record of work for people and agents.** Every change to a work item (epic,
issue, task, change, goal) is a signed event in an append-only log, and an item's state is a
deterministic fold over its events. Agents are first-class clients: they claim work with leases,
write notes and evidence, and cannot mark work done on their own. People and trackers such as
GitHub see the same record.

sharedcontext is a Rust library with a reference service, a stdio MCP server and a second
implementation of the fold in TypeScript. It is dual-licensed under MIT and Apache-2.0.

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

`ticket-mcp --seed-demo` is the stdio MCP server over a demo log on its own: it reads JSON-RPC on
stdin, so point an MCP client at it rather than running it in a shell.

To run the service for a team, follow the [operator runbook](docs/runbook.md): build, configure,
create the first project, connect auth and GitHub, and set up backups.

## The crate

One crate, `sharedcontext`, with one module per part:

| Module | What | Feature |
|---|---|---|
| `signed` | the NIP-01 envelope, BIP-340 signatures, canonical content, the actor registry | always |
| `work` | payload types, the pure fold, the validating log with reactions and sweeper, policy and its rules | always |
| `directory` | the directory port (`members(org)`, `memberships(user)`) and the org-model rules | always |
| `store` | the fjall store, shipping and restore | `store` |
| `retention` | the archive tier (Parquet segments with `parquet`) | `retention` |
| `mcp` | the MCP tools over the store, and `ticket-mcp` | `mcp` |
| `github` | GitHub projection and the webhook intake | `github` |
| `service` | the tenant service, as a library a binary composes | `service` |

The default features are `service` and `parquet`. `s3` adds the S3-compatible ship target,
`conformance` the conformance suite, `dev-signer` a test-only signer, and `dev-tools` the
development and benchmark binaries (fixture generator and checker, benchmarks, the store's crash,
latency and memory harnesses; only `sharedcontext-store-check` of the store tools builds without
it).

**Composing your own service.** The service is a library with three plug points: tracker
plug-ins (a tracker's section is `adapters.<name>`), a directory client, and a part that runs
in-process over the store with its own config section. Admission rules are policy, not code.
Build a `Composition`, pass it to `service::cli::run`, and run the conformance suite against
your binary in CI (`--features conformance`). See [the service docs](crates/sharedcontext/docs/service.md).

## JavaScript and TypeScript

The npm package `sharedcontext` (in [`js/`](js/README.md)) is the contract for JavaScript and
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
| `js/` | the npm package `sharedcontext` (TypeScript, built with `tsc`; its schemas are copies of the contract's, checked byte for byte in CI) |
| `docs/` | the operator runbook and the GitHub adapter |

## Documentation

- [Operator runbook](docs/runbook.md): install, configure, first start, auth, GitHub, storage and
  backups, upgrades, monitoring, troubleshooting.
- [The service](crates/sharedcontext/docs/service.md): config, profiles, refusals, plug points.
- [The store](crates/sharedcontext/docs/store/store.md) and [retention](crates/sharedcontext/docs/retention.md).
- [The GitHub adapter](docs/github-adapter.md).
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
