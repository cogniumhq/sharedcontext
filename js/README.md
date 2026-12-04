# @sharedcontext/sdk

The `sharedcontext/1` work contract for JavaScript and TypeScript: what a client of a sharedcontext
service needs to write and read work items without holding the logic twice.

- **The contract's JSON Schemas**, shipped as files (`@sharedcontext/sdk/schemas/<file>`), and a
  `validate(schema, value)` that checks a value against any of them (draft 2020-12, only the
  keywords the contract uses). It throws for a schema file or fragment the package does not have.
- **The directory contract's JSON Schemas** (`sharedcontext-directory/1`, a directory's two HTTP
  pages: `@sharedcontext/sdk/schemas/directory/<file>`), so a directory server written in
  JavaScript can check what it serves:
  `validate("sharedcontext-directory-1/members.schema.json", page)`.
- **TypeScript types** for the content of every event type (generated from
  `content.schema.json`), for the signed envelope and for the MCP tools' arguments and results.
- **Event helpers**: the core's canonical JSON, the unsigned event template, the NIP-01 id, and the
  core's envelope check. Signing goes through a `SharedcontextSigner` port: the package never holds
  a key.
- **A small MCP client** for the service's `/mcp` (streamable HTTP, stateless JSON): `submit` and
  `write`, `state`, `context`, `subscribe`, `changes`, `next`, `claimNext`, `draft`, `close`,
  `stats`, `listTools`, `nodeEvents`, and `call` for any other tool.

An ES module (`import`) with no runtime dependencies. It runs on Node 20 and later, in browsers,
Deno, Bun and Cloudflare Workers: hashing is Web Crypto, the schemas are embedded (no file system),
and the types need neither DOM nor Node typings.

## Use

```sh
npm install @sharedcontext/sdk
```

```ts
import { SharedcontextClient, eventTemplate, type SharedcontextSigner } from "@sharedcontext/sdk";

const client = new SharedcontextClient({ baseUrl: "https://work.example.com", token });

// the caller's signer holds the key (a remote signer, a NIP-46 bunker, a local key in tests)
const signer: SharedcontextSigner = mySigner;

const t = eventTemplate({
  pubkey: signer.pubkey,
  createdAt: Math.floor(Date.now() / 1000),
  type: "node.created",
  project: "pj_…",
  clientId: "create-task-42", // idempotency: an exact resend answers the first append
  node: "tk_42",
  content: { kind: "task", title: "Rotate the staging key", labels: ["ops"] },
});
const { seq } = await client.write(signer, t); // signs, checks the signer answered this template, submits

const view = await client.state("tk_42"); // the node folded, or null
const page = await client.subscribe(0, { node: "tk_42" }); // its events
```

Refusals are `SharedcontextRefused` with a stable `reason` (`role_not_allowed`, `node_not_found`,
`signer_not_caller`, …; the full lists are `REJECT_REASONS`, `TOOL_REASONS` and `AUTH_REASONS`).
Anything else a server sends stays out of the error's message. A service that cannot be reached
in time (default 10 s per call) is `SharedcontextUnavailable`.

```ts
import { validate, checkEvent, verifyEvent } from "@sharedcontext/sdk";

validate("content.schema.json#/$defs/node.created", { kind: "task", title: "x" }); // {valid, errors}
await verifyEvent(event, { receivedAt }); // the core's stateless check, without the signature: null or a reason
await checkEvent(event); // the contract's shape: envelope, id, canonical content, content by type
```

`checkEvent` checks an event you are about to write. A stored event written under a newer minor of
the contract (an unknown type, or content fields this contract does not define) fails it even
though the log accepted it.

## Agreement with the core

The Rust crate `sharedcontext` is the reference. This package's tests run in the core's tree and
check, against the core's own fixture log (every event written and signed by the core):

- canonical JSON and NIP-01 ids byte for byte, every event rebuilt from its parts to the same id;
- the envelope check's answer for every logged event and every envelope negative;
- the validator's answer, error for error, against the repository's own contract check, over every
  case of the contract's cases files and every fixture line;
- the constants and reason lists, read from the core's source;
- the shipped schemas, byte for byte with the contract's (the directory contract's with the
  crate's `contracts/sharedcontext-directory-1/`), and every example of the directory contract
  valid.

What the package does not do: verify BIP-340 signatures (use any NIP-01 library; the service
verifies every event), and decide what the log's state and policy decide (claims, gates,
transitions, roles): content that passes here can still be refused.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Repository: https://github.com/cogniumhq/sharedcontext.
