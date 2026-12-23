# sharedcontext/1

The work items contract that sharedcontext's signed log and MCP tools serve: the signed event
envelope, the content of each event type, the event as the log stores it, the MCP tools with their
arguments and results, and the reads that later minors add. The JSON Schemas (draft 2020-12) in
this folder define the contract; the code in `crates/sharedcontext` is checked against them.

## Versions

`sharedcontext/1` is the major: every event carries the tag `v = "1"`. A minor is additive: new
types, fields, values, reads or reject names. An older log refuses what a newer minor adds
(`unknown_field`, `unknown_type`), and an older fold ignores the field or skips the type.

- **1.0**, the base contract. Its content shape is kept, frozen, in
  `history/content-1.0.schema.json`, so that a case can say what a 1.0 log answers.
- **1.1, multi-repo**: a project lists its repositories (`project.created.repos`,
  `project.repo_set`), a node and some events name a repository, and a registry key can be scoped
  to one repository (`repo_out_of_scope`). `content.schema.json` holds 1.0 and 1.1 together.
- **The change feed, changes@1**: the read-only tool `changes`, which answers what changed after a
  cursor without the body. No event type or content changes. The page is in
  `changes.schema.json`, the tool and its arguments in `mcp-tools.schema.json`. Served only with
  `feed.changes` on.
- **1.5, the execution vocabulary**: runs and attempts (`run.planned`, `run.decided`,
  `attempt.started`, `attempt.ended`), the lesson layer on `note.added`, a visibility mark, the
  reads `run_events` and `claim_state`, and two reject names. In `execution.schema.json`; served
  only when the policy turns `execution.vocabulary` on.
- **1.6, context provenance and lessons**: lessons pinned with `context.pinned`, and the context
  bundle pinned field by field, with each item's provenance and a size budget. Stacked on 1.5, in
  `context.schema.json`; served only with the policy switch `context.provenance` on.
- **1.7, role mapping**: a steward-signed `params.directory_roles` section of
  `project.policy_set` maps directory roles to log roles, and the log refuses a policy, profile or
  rule change that would leave no steward (`last_steward`). Served only with `org.directory_rules`.
- **1.8, the lineage read**: the read-only tool `lineage` ("what closed this, and on what
  evidence?"). In `lineage.schema.json`; served only with the service's `reads.lineage` on.
- **1.9, the project's own names**: the policy-version hash input `sharedcontext-policy-version/1`
  (so every stored event's `policy_version` differs from an earlier binary's for the same
  policy), the job-envelope media types `application/vnd.sharedcontext.nip01+json` and
  `application/vnd.sharedcontext.context+json`, the body token's `aud` `sharedcontext` and `typ`
  `sharedcontext-exec/body`, the tracker markers (`<!-- sharedcontext:node=` on GitHub, the
  `sc:` label namespace, Plane's `external_source` `sharedcontext`), and on disk the store format
  `sharedcontext-store/N` and the archive footer. No shape changes; `v` stays `"1"`. The earlier
  names are not read, so this would be a major; it is a minor because no log of the earlier names
  is kept (test logs were recreated, not migrated). Released in 0.3.0.
- **1.11, an agent cancels its own change**: with `close.change.creator_cancels_without_pr` on, the
  agent key that created a change may close it `cancelled` while no pull request was reported on it.
  `cancel.reason` is then one of `no_pull_request`, `run_failed`, `run_cancelled` or `superseded`,
  and free text goes in `reason` beside `cancel`. No shape changes. 1.10 is taken by a minor a
  profile has adopted and this core does not serve.

Minors are numbered in the order they are built, and a number is never reused. Profiles of this
contract use the same numbers. This folder has no schema for minors 1.2 to 1.4 or 1.7. The 1.5,
1.6 and 1.8 definitions are not yet merged into `content.schema.json` and `mcp-tools.schema.json`;
1.9 and 1.11 change no schema.

## Files

- `event.schema.json`: the event envelope, a NIP-01 event of kind 7411, and its tags.
- `stored-event.schema.json`: an event as the log stores and serves it, with `seq`, `received_at`
  and `policy_version`.
- `content.schema.json`: the content of each event type, keyed by the `w` tag (1.0 and 1.1).
- `history/content-1.0.schema.json`: the 1.0 content shape, frozen.
- `mcp-tools.schema.json`: the MCP tools, their arguments and their results.
- `changes.schema.json`: the change feed's page, change and refusal (changes@1).
- `execution.schema.json`: 1.5, the execution vocabulary.
- `context.schema.json`: 1.6, context provenance and lessons.
- `lineage.schema.json`: the lineage read's arguments and answer.
- `fixtures.json`: pins the committed fixtures in `crates/sharedcontext/fixtures/` by sha256 and
  size, and names the fixture lines the schemas must refuse.
- `cases/multi-repo.cases.jsonl`: 1.1 cases against `content.schema.json`, with what the 1.0 shape
  answers.
- `cases/changes.cases.jsonl`: change feed cases against `changes.schema.json`.
- `cases/changes-args.cases.jsonl`: change feed cases against `ChangesArgs` in
  `mcp-tools.schema.json`.
- `cases/context.cases.jsonl`: 1.6 cases against `context.schema.json`.
- `cases/lineage.cases.jsonl`: lineage cases against `lineage.schema.json`.

A cases file has a header line, then one case per line: `{label, schema: a $defs name, expect:
valid | invalid, why?, value}`, plus the fields its header names.

## How the code is checked

`npm test` in `tools-node/` runs `../../contract-check.mjs` and its self-test,
`../../contract-selftest.mjs`. Neither needs a build. The check:

1. finds every file in this folder other than this README exactly once in the table below, with
   its sha256 and size, and the committed fixtures with the sha256 and size `fixtures.json` pins;
2. lints every schema: only keywords its validator (`../../contract-schema.mjs`) implements, and
   every `$ref` resolves;
3. validates the fixture log `crates/sharedcontext/fixtures/log-0.2.jsonl` line by line (stored
   shape, envelope, NIP-01 id, canonical content, content by type), and requires that the
   newer-minor lines `fixtures.json` names are refused;
4. runs every cases file: each positive valid, each negative refused, and for the 1.1 cases what
   the 1.0 shape answers;
5. validates what the code serves: the context bundles in
   `crates/sharedcontext/tests/work/context/bundles.jsonl` as `ContextBundle`, and the lineage
   answers in `crates/sharedcontext/tests/work/lineage/answers.jsonl` as `LineageResult`;
6. requires that every negative in `crates/sharedcontext/fixtures/negative-events.jsonl` whose
   refusal the shape decides is refused;
7. compares the code with the schemas, read statically from the Rust source: the MCP tools the
   server registers, their argument structs and fields, the event type each write tool appends,
   the envelope structs and constants, the known event types and the per-type field table
   (`../../content-fields.json`).

A difference between the code and the schemas is recorded in `../../contract-findings.json`, as its
whole difference (field, code shape, schema shape). The check fails on a difference that is not
recorded, on a recorded one that changed, and on a recorded one that no longer occurs.

## Changing the contract

A change to a schema is a change to the contract. Make it together with the code that serves it
and its cases, in the same change, and update the pins below; record or remove entries in
`../../contract-findings.json` as differences open or close. A change to the committed fixtures
updates their sha256 and size in `fixtures.json`, and then the row of `fixtures.json` below.

The npm package ships copies of the schema files (`../../../js/schemas/sharedcontext-1/`): copy a
changed schema there in the same change. CI compares them byte for byte.

A row is the file's path in this folder, `sha256sum <file>` and `wc -c < <file>`.

## Pins

| File | sha256 | Bytes |
|---|---|---|
| `event.schema.json` | `07acc5323dc15dafb7c1a0c09f40e8c5ed89c1c88a5b14fd7d1273b047015c4a` | 4366 |
| `stored-event.schema.json` | `e3e5b7b3cf6accc70cfb145b1e941b346f9ebb1a92d1e6c6398851e0e3d59b64` | 1154 |
| `content.schema.json` | `084c9f21855625c8e0324c1c94e52a1647e1810416f9b18dda1b7ec059db7eef` | 54326 |
| `history/content-1.0.schema.json` | `a7360a887e502f075b50e8fb01191c9f22154b9cdff370f9dfd1c8175b191f0b` | 47103 |
| `mcp-tools.schema.json` | `0c7fdd5562319a561b761d892c72992e2b6332ba4867ad4f7075feaf9debfe57` | 33585 |
| `changes.schema.json` | `f877ff020fcd8f7cb81c0c65587471d399105a1c96e19076a94c127b32599d0a` | 6380 |
| `execution.schema.json` | `7c66165f318bfafd3b05ceb30a51acbe2e728dceb8a444705f63ac22c1b3b1f1` | 21163 |
| `context.schema.json` | `1c8baa8df4a8d66f0f9ccf8343b54b4b085578e8193cad83943bc63f1da0f633` | 15779 |
| `lineage.schema.json` | `e8f87df585ef36ba5b2223bc87578e11b3c46f501d22df37ec1a94086cac7000` | 18764 |
| `fixtures.json` | `f3aeb25478e70e0608e71783a67e6802fb4f6cfda03ceb67708fa19ee0aca1e2` | 2460 |
| `cases/multi-repo.cases.jsonl` | `1c5af656d0c805269008bb997797fc26d1668e19f5004b4a1ff10dcb272a9db7` | 8143 |
| `cases/changes.cases.jsonl` | `20280656719683a98ff1fe57f7fcc0f6f9a1ff41842f4d2a625e51b250189f07` | 3805 |
| `cases/changes-args.cases.jsonl` | `b0c7aa8b1d3068fffc1fded8e50bc7ad0032cdd0ec14fc58f13accc504594e94` | 1686 |
| `cases/context.cases.jsonl` | `a106f9b8fd57d25e11ae46f64b851c7851d554632c84a24d6a985d3591a59120` | 100427 |
| `cases/lineage.cases.jsonl` | `85e333dd8bfb5abd6dfdea69b6b700ac93a4a5303267e0538831c4efd57c0e8e` | 50852 |
