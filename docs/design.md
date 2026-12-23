# sharedcontext — design

The design of the core as built, in one public document. It is a skeleton at 0.4.1: each section
states the rule the code keeps and names the module and the document that carry the detail; the
sections marked *to fill* are headings only, kept so that the document's shape is complete. The
code and the published contracts win over any sentence here. Deployment and the execution seam
(how a job runner drives claims) are not here: they belong to whoever composes the service.

## 1. Shape in one line

A node (epic, issue, task, subtask, change) is a fold over the signed events that name it. Events
are Nostr NIP-01 events in one regular kind, ordered by the store's append sequence, validated at
the log against the project policy, and projected everywhere else.

```
agent / person / adapter / system ──sign──▶ event ──verify+validate──▶ log (truth)
                                                                         │ fold
                                                                         ▼
                                             node state (cache) ──▶ MCP · trackers · views
```

Modules: `signed` (envelope, signatures, registry), `work` (types, fold, log, policy),
`directory`, `store`, `retention`, `mcp`, `github`, `service` (`crates/sharedcontext/src/lib.rs`, "Features").

## 2. Envelope

A plain NIP-01 event; nothing relay-specific in the signed body (`crates/sharedcontext/src/signed/event.rs`).

| Field | Rule |
|---|---|
| `id` | sha256 of the NIP-01 serialization |
| `pubkey` | the actor's x-only secp256k1 key; the role comes from the registry (§7), never the event |
| `created_at` | the client's clock, informational; ordering is the store sequence. The log rejects `created_at > received_at + 900 s` and, with a past bound configured, too old a time (`crates/sharedcontext/docs/service.md`, "The past bound") |
| `kind` | `7411`, one regular kind (`TICKET_KIND`) |
| `tags` | single-letter indexes: `w` type, `n` node, `j` project, `c` idempotency id (≤ 64 bytes, unique per key), `v` schema major, `e` causal reference, `p` counterparty |
| `content` | canonical JSON: compact, keys sorted bytewise, raw UTF-8, integers without fraction or exponent |
| `sig` | BIP-340 Schnorr over `id` |

Beside the event, never hashed: `seq`, `received_at` (ms), `verified`, and for the reject journal
the reason. The fold's input is `(seq, received_at, event)`; `received_at` is authoritative for
lease arithmetic only. Ids: `tk_` + ULID for nodes, `pj_` + ULID for projects.

## 3. Event types and payloads

Type names are `<subject>.<verb>` in the `w` tag; the contract `sharedcontext/1`
(`tools-node/contracts/sharedcontext-1/`, schemas in `js/schemas/`) is the normative list, with
its minors recorded there. Groups: project (`project.created`, `project.policy_set`), node
lifecycle (`node.created|updated|linked|unlinked|moved|split|merged|closed|reopened`), goals
(`goal.measures_set`, `measure.observed`), context and notes (`context.pinned`, `note.added`,
`note.reacted`), work (`claim.taken|renewed|released|expired`), transitions and gates
(`state.transitioned`, `gate.approved`, `gate.cleared`), evidence (`findings.seen`,
`evidence.attached`, system-signed), adapters (`ref.set`, `adapter.synced`,
`change.external_event`, `external.state_changed`), the org section (`actor.enrolled`,
`project.profile_set|rule_set|budget_set|budget_incident|repo_set`, `cost.recorded`,
`session.extra`). Payload types: `crates/sharedcontext/src/work/types.rs`; the list the log knows: `KNOWN_TYPES`.

## 4. Fold and validation

1. Order is `seq`, the append order at the one service of a log. `created_at` never orders.
2. Validate before append (`crates/sharedcontext/src/work/log.rs`), in order: signature → schema version, type and
   time bounds → idempotency (`c` seen for this key returns the existing `{seq, id}`) → actor
   lookup → rate limit → role → node exists and is open, unless the type is allowed on a closed
   node → the kind rules. Every reject has a name, one list for the journal and the MCP errors
   (`RejectReason`, `crates/sharedcontext/src/signed/verifier.rs`).
3. The fold is pure: `state' = apply(params, state, (seq, received_at, event))`
   (`crates/sharedcontext/src/work/fold.rs`). Policy params are bound by `project.policy_set`, so a change is in the
   log. Unknown optional fields are ignored; unknown types under the same major are skipped.
4. Derived per node, never stored as truth: state, claim, handoff, `claimable(viewer)`,
   blockers, gate, children, edges, covers, linked changes, close history. The TypeScript fold
   (`tools-node/fold-ts/`) is byte-equal to the Rust fold on the fixture.
5. The canonical snapshot per node is the byte-equal target for a second fold
   (`crates/sharedcontext/fixtures/expected-state.json`; `crates/sharedcontext/fixtures/README.md`).

## 5. Close policy per kind

Close is a service reaction for every kind: the service re-evaluates the rule on each triggering
event and appends `node.closed{evidence}` itself; the MCP `close` tool means "evaluate now". An
issue reaches `done` only on a qualifying run (`findings.seen` + `evidence.attached` sharing
`run_id`) that lists every fingerprint under `gone[]`, with every linked change `done`. A change
closes on `change.external_event{merged}` plus evidence for its head. A change
is cancelled by the system (`closed` without a merge) or a steward; with
`close.change.creator_cancels_without_pr` on, also by the agent key that created it, while it has no
pull request. An override close names
its policy clause and is marked apart; a later run that still sees the fingerprints reopens it.
Suppressions are updates, not closes. *To fill:* the table per kind (`crates/sharedcontext/src/work/log.rs`, close).

## 6. Leases

A `claim.taken` holds a node for `lease_s` from its `received_at`, capped by `max_lease_s`;
only the claimant renews, each renewal restarts the lease, and `max_hold_s` caps the total hold.
The sweeper (system key) appends `claim.expired` for every lapsed claim: expiry is an event, the
fold never reads a clock. A claim does not change state. A handoff (`released{handoff, to}`) opens
a grace during which only `to` may claim. Rejects: `already_claimed`, `lease_lapsed`,
`not_claimant`, `claim_mismatch`, `max_hold`.

## 7. Actors, keys and roles

Roles `agent`, `person`, `steward`, `system`, `adapter`; the actor registry is part of the
project policy (`pubkey → {role, label, owner, stage, limits, expires_at}`), changed by
`project.policy_set`, effective from the next seq, and history is re-verified against the version
in force at each seq (`crates/sharedcontext/src/signed/registry.rs`). A directory (`crates/sharedcontext/src/directory/`, the contract
`sharedcontext-directory/1`, `crates/sharedcontext/docs/directory-http.md`) maps an org's people and agents to roles
and drafts the registry changes a steward signs. *To fill:* the per-role table of what each may
sign (`crates/sharedcontext/policy/default-policy.json`, `who`).

## 8. Reference store

One fjall database per log, opened by one process (`crates/sharedcontext/src/store/`; `crates/sharedcontext/docs/store/store.md`). `events`
is the truth, append-only; every index is a pure function of it and is rebuilt by the same replay
path; `node_state` is a cache. Each append batch is one write batch committed `SyncAll`, acked
after commit; concurrent writes are group-committed. The first open records the policy under
`meta/policy`. Shipping streams framed, manifested, compressed segments to an object store and
restore replays them (`crates/sharedcontext/src/store/ship.rs`); the archive tier moves cold seqs into Parquet segments
(`crates/sharedcontext/docs/retention.md`). *To fill:* the keyspace table and the store-format history.

## 9. MCP tools

The tools over the store (`crates/sharedcontext/src/mcp/mod.rs`; the list is `tools/list` of a running `ticket-mcp`):
reads (`next`, `ready`, `context`, `state`, `stats`, `subscribe`, `changes` behind the feed
switch, `lineage` behind the reads switch), `draft` (the exact event a write wants), and writes,
each of which takes a pre-signed event (`claim`, `release`, `renew`, `note`, `pin`, `link`,
`move`, `split`, `merge`, `gate_clear`, `goal_create`, `goal_measures`, `goal_close`, `submit`,
`close` as "evaluate now"). The server never holds client keys: the client signs, the server
verifies and appends. Errors use the reject names of §4. An agent-side server may hold its own
agent key for one-call `claim_next`. *To fill:* the tool table with arguments.

## 10. Adapters, projections and field ownership

One port, `SharedContext` (`append`, `read`, `events`, `capabilities`); native is the reference.
A tracker connects as a projection (the log owns every field) or as the source of truth for the
fields it owns, declared in the policy; an adapter signs with its own key. GitHub is in the core
(`crates/sharedcontext/src/github/`, `docs/github-adapter.md`: projection, webhook intake, the change's external
events). Other trackers are plug-ins of a composed binary (`crates/sharedcontext/docs/service.md`, "What a binary
composes"). *To fill:* the field-ownership table and the mapping notes per tracker.

## 11. The org model

People, agents and their sponsors live in the directory; the log records enrolment
(`actor.enrolled`), sponsorship and budgets (`budget.*`, `cost.recorded`, totals in the store),
and policies attach at project, role, actor and goal scope (`crates/sharedcontext/src/work/org.rs`, `goals.rs`,
`directory_roles.rs`). Writes are one-way: the directory never writes the log except through a
steward's signature. *To fill:* budgets and the four scopes.

## 12. The service

`sharedcontext-service` composes the store, the MCP routes, the sweeper, shipping, the GitHub
adapter, the directory loop, health and metrics into one tenant process (`crates/sharedcontext/src/service/`;
`crates/sharedcontext/docs/service.md`; the operator's view in `docs/runbook.md`). Config is one file; readiness
reports degraded parts by name; MCP auth is a bearer exchanged for a short token. The conformance
suite (`service::conformance`) runs a composed binary against the fixture.

## 13. Decisions

*To fill:* the decisions this design rests on, with their dates, carried over from the design the
core was built from, where they are not already stated as rules above.
