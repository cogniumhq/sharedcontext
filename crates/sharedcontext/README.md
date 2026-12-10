# sharedcontext

A shared, signed record of work for people and agents: every change to a work item is a signed
Nostr NIP-01 event in an append-only log, and an item's state is a deterministic fold over its
events. Agents claim work with leases, write notes and evidence, and cannot mark work done on
their own; people and trackers such as GitHub see the same record.

This crate holds the whole core, one module per part:

| Module | What | Feature |
|---|---|---|
| `signed` | the NIP-01 envelope, BIP-340 signatures, canonical content, the actor registry | always |
| `work` | payload types, the pure fold, the validating log, policy and its rules | always |
| `directory` | the directory port and the org-model rules; `directory::http`, the generic client of the open contract `sharedcontext-directory/1` ([docs/directory-http.md](https://github.com/cogniumhq/sharedcontext/blob/main/crates/sharedcontext/docs/directory-http.md), schemas in [`contracts/sharedcontext-directory-1/`](https://github.com/cogniumhq/sharedcontext/tree/main/crates/sharedcontext/contracts/sharedcontext-directory-1)) | always; the client `directory-http` (on with `service`) |
| `store` | the fjall store, shipping and restore | `store` |
| `retention` | the archive tier (Parquet segments with `parquet`) | `retention` |
| `mcp` | the MCP tools over the store, and the stdio server `ticket-mcp` | `mcp` |
| `github` | GitHub projection and the webhook intake | `github` |
| `service` | the tenant service (`/mcp` over streamable HTTP), as a library a binary composes | `service` |

Default features: `service` and `parquet`. Others: `s3` (the S3-compatible ship target),
`directory-http` (the generic HTTP directory client alone, without the service), `conformance`
(the conformance suite a composed binary runs in CI), `dev-signer` (a test-only signer),
`dev-tools` (the development and benchmark binaries: the fixture generator and checker, the sign
and fold benchmarks, and the store's crash, latency and memory harnesses).

```toml
# only sign, verify and fold events
sharedcontext = { version = "0.4", default-features = false }
```

The binaries `sharedcontext-service`, `sharedcontext-steward`, `ticket-mcp` and
`sharedcontext-store-check` build with the default features; the other `sharedcontext-store-*`
harnesses and the development binaries need `dev-tools`. The operator runbook, the module
docs, the contract's JSON Schemas and the test-only TypeScript fold that CI checks against this
crate's are in the repository: https://github.com/cogniumhq/sharedcontext.

Licensed under either of Apache-2.0 or MIT, at your option.
