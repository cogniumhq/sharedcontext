# sharedcontext::store — fjall behind the `SharedContext` port

Reference store for the ticket event log: its process model, keyspaces, append path, open, reads,
shipping and sizing. Measured numbers come from a store benchmark on a 2 vCPU VM unless marked
*this crate*.

## 1. Process model

- **One process opens fjall: the tenant ticket service.** fjall is single-process (no read-only
  open, no checkpoint API). MCP server, sweeper and shipper run inside the service; everything
  else follows `events(after_seq)` or the shipped segments.
- Inside the process: **one writer thread** owns the log's `Log` (validation + fold). Every other
  thread reads the keyspaces directly (`read`, `events`, `expired_claims`, the shipper's snapshot).
- **fjall is the only full copy of the log.** The log's `Log` (`work`) holds no events and no node state: it
  validates and folds against `FjallState` (`src/store/fjall_state.rs`), the log's `StateSource` over the
  keyspaces (the trust argument: §4, "Trust").
- `FjallStore` is `Send + Sync`; share it behind an `Arc`. Dropping the last handle stops the
  writer after it has committed what was queued.

## 2. Layout

Directory = one fjall `Database` per tenant. Keyspaces:

| Keyspace | Key → value | Class |
|---|---|---|
| `events` | `seq (u64 BE)` → `received_at_ms (u64 BE) ‖ verified (u8) ‖ event JSON` | **truth**, append-only |
| `event_by_id` | `id (32 raw)` → `seq (u64 BE)` | index |
| `events_by_node` | `node_id ‖ seq` → `()` | index |
| `events_by_project` | `project_id ‖ seq` → `()` | index |
| `idem` | `pubkey (32 raw) ‖ client_id` → `id (32 raw) ‖ written_at_ms (u64 BE)` (a value written before idem retention existed is the 32-byte id alone, dated `meta/idem_epoch`) | index (validation); entries expire after `idem_retention_days` (default 30) and the sweeper compacts them |
| `claims_live` | `lease_until_ms (u64 BE) ‖ node_id` → `claim id (32 raw)` | sweeper index |
| `claim_by_node` | `node_id` → `lease_until_ms ‖ claim id` | index |
| `node_state` | `node_id` → JSON `{v: 2, folded_to_seq, node: NodeState, changes_for?}` | **cache**, rebuildable; the log validates against it |
| `blobs` | `digest` → bytes | content (reserved, unused by this crate yet) |
| `rejects` | `reject counter (u64 BE)` → `reason ‖ 0x00 ‖ JSON {received_at_ms, detail, raw}` | operational |
| `meta` | `format` (`sharedcontext-store/4`), `node_state_version (u32 BE)`, `fold` (`folded_to ‖ node_count ‖ unverified_frames`, u64 BE each), `project_state` (JSON `{project, skipped, registries}`), `ship_checkpoint (u64 BE)`, `idem_epoch (u64 BE ms)`, `policy` (JSON: the policy document the store was created with, §4) | derived (`fold`, `project_state`) / operational / `policy` written once |

Invariants:
- **Every index is a pure function of `events`.** The live path, the restore path and the
  rebuild share one writer (`FjallState::prepare`); test (d) (§10) checks all six indexes and
  `node_state` are byte-identical after restore.
- `node_state` entries: `changes_for` is the issue's linked changes (`linked_changes`;
  omitted when empty), `folded_to_seq` the last seq whose fold changed the entry (own events and
  side effects: a parent's `children`, a blocks target's `blocked_by`, a merge target's `covers`,
  a new linked change, a goal's `served_by`). The log reports the exact set of changed nodes per batch.
- **Goals** live in the same entry: a goal's `owner`, `horizon`, `weight`,
  `measures`, `measures_history`, latest `observations` per measure and **`served_by`** (the nodes
  with a live `serves` edge to it — the reverse index progress walks from); a work node's `serves`
  edges are in its `edges`. All omitted when empty, so a log without goals writes byte-identical
  entries. `node_state` stays **v2**: the new fields are serde-optional and no log written before
  goals can contain a goal event (the kind and the edge were refused), so nothing is rebuilt.
- `meta/fold.folded_to == head` ⇔ `node_state`, the claim indexes and `meta/project_state` are
  folded to the head. They commit in the same `WriteBatch` as the frames, so they agree after any
  crash.
- Server fields (`received_at_ms`, `verified`) prefix the signed body, never sit inside it.
  The log counts `received_at` in **seconds**; the store converts `ms / 1000` when it hands a
  `StoredEvent` to the log, in the live path and on replay alike, so the log's state is reproducible.
- Claim indexes are derived from the log's folded `NodeState.claim` after each batch, not from the
  raw event, so they cannot disagree with the fold (`lease_until_ms = claim.lease_until * 1000`).
- `rejects` has its own counter: a rejected event has no `seq`.

## 3. Append path

```
append(json)
  → writer queue (bounded, backpressure)
  → writer thread, one `work` Batch (overlay) per group commit; for each queued job
       idem pre-check: stored id == presented id (and it recomputes) → Duplicate{seq,id,new:false}
       work::Log::stage(batch, raw, received_at_s) — validates against FjallState + batch,
         folds the event and its reactions into the batch → New | Duplicate | Reject
       rejects (the client's and any refused reaction): journal entries in the WriteBatch
     end of batch: FjallState::prepare writes into one WriteBatch
       frames + event_by_id, events_by_node, events_by_project, idem for every event
       per changed node: node_state entry + claims_live/claim_by_node (from the folded claim)
       meta/fold (every batch), meta/project_state (when it changed)
     commit with PersistMode::SyncAll; then FjallState::install (head, project, open claims, LRU)
  → ack every caller of the batch (only after commit returned)
```

**Where validation reads.** `FjallState` serves the log's `StateSource`: `node_state` through a
byte-bounded LRU (`node_cache_bytes`, 16 MiB serialized), `idem` and `event_by_id` for
idempotency, `events` for `close` on a closed node; the head, project header, registry versions
and the per-key open-claims index are in memory (loaded on open). Events staged earlier in the
same batch are visible through the log's overlay (`View`), so a group-committed batch validates as
if each event had been committed alone. A read error is latched and fails the whole batch; it is
never taken for "absent".

**Group commit.** The writer always drains whatever is already queued into one batch, so a
sequential single writer never waits. The fsync of the previous batch is the natural window:
arrivals during it form the next batch. `GroupCommit::window` (default 0, clamped to ≤ 5 ms)
adds a hold after contention is seen; with synchronous callers it only adds latency (*this
crate*, release, 8 writers: 0.14 ms/event at window 0 vs 0.83 ms/event at 5 ms), so leave it at
0 unless clients pipeline. Test (g): 8 writers × 1000 events, all acked seqs unique and contiguous.

**Commit failure** (disk full, I/O error) or a latched read error: nothing of the batch reached
memory (it is installed only after the commit returned), so the log is never ahead of disk. The
writer still poisons the store (every later call returns `Unavailable`) because fjall may refuse
writes after a journal failure; the service reopens (O(meta)). Nothing was acked that is not on
disk.

**Batch API.** `append_batch(Vec<String>)` commits many events under one fsync with per-event
results; use it for bulk imports (`findings.seen` bursts). Measured: 21 K ev/s at batch 100.

**`verified`.** Framed `1` when the store was opened with a verifying configuration (`Strict`,
`Custom`: signatures checked by the log's validation), `0` under `IdOnlyForTests`.

## 4. Open

1. Open the database, check `meta/format` (`sharedcontext-store/4`; a `/1`, `/2` or `/3` store is
   migrated to `/4` in one durable batch: its frames and 32-byte idem values decode unchanged,
   and the cost totals move from the project header into the `cost_totals` keyspace; an older
   binary refuses a `/4` store). Write `meta/idem_epoch` (the open clock) if it is absent: the date of idem values
   written before idem retention existed. No idem value is rewritten; open stays O(meta).
   **Policy**: an open that finds no events records its config's policy document in
   `meta/policy`; every later open compares its policy's digest with it and says so in
   `OpenReport::policy` (`matches` · `differs` · `not_recorded` for a store created before the key
   existed; nothing is recorded then). An open with `StoreConfig::policy_from_store()` folds and
   checks under the recorded document instead of its own (the store's `check` bin does). A
   differing policy is reported (and warned about on stderr), not refused, unless the config
   asks for it (`refuse_policy_mismatch()`: `StoreError::PolicyMismatch` before any derived
   state is loaded or rebuilt). A restore (§7) records the shipped policy when the manifests
   name one, else none (§9.1).
2. **O(meta) path** — `meta/node_state_version == NODE_STATE_VERSION` (3; v3 adds `NodeState.repo`, for projects with several repositories) and
   `meta/fold.folded_to == head`: load the project header, skipped list and registry versions from
   `meta/project_state`, and the open-claims index from `claim_by_node` (one `node_state` read per
   live claim). **No event is read**; the LRU starts empty and fills on demand. If the
   configuration verifies signatures and `meta/fold.unverified_frames > 0` (frames appended under
   `IdOnlyForTests`), exactly those frames are re-verified (and open fails `Corrupt` if one does
   not verify). This VM: a 300 K-event store opens in 0.13 s (before: 6.6–7.9 s), all of it
   fjall's journal recovery (bounded by `max_journaling_bytes`, §9).
3. **Rebuild** — otherwise (a store written before `node_state` v2, a layout bump, a crash
   mid-rebuild): remove `meta/fold`, clear `node_state` and the claim indexes, then stream
   `events` **once**: contiguous seqs, every id recomputed (torn/corrupt frame → `Corrupt`),
   `verified = 0` frames re-verified under a verifying configuration, each event folded with the log's
   `Log::restore_into` (no validation, no rate tokens, no reactions: reactions are in the log as
   their own events), the derived state written every 10 000 events through the live writer,
   `meta/fold` and the version written last. `OpenReport { replayed, events_read }` = `head`.
   Tests (f) and (m2). **A store that archived** (retention tier): the seqs its `archived` index names are
   merged back in seq order from `StoreConfig::archive` (an `ArchivedFrames` source; the retention
   crate's `SegmentFrames` fetches and checks each segment). They only feed the fold: no hot frame
   or index is written for them. Each run must start at the next expected seq, end before the next
   hot seq and be covered frame by frame by the source. Without a source the rebuild fails
   `seq gap on open` and names the segment. `OpenReport::archived_read` counts those frames
   (`tests/retention/rebuild.rs`).
4. Start the writer thread.

**Trust.** Open never re-verifies a frame marked `verified = 1`: it was written only in the batch
whose staging verified it, atomically with its indexes, by the only process that writes the
database. Re-verification of the whole history
(§7: after a key rotation, on an operator's request) is explicit: `FjallStore::verify_history()`.

**Verification.** `StoreConfig::new` = `Verification::Strict` (`sharedcontext::signed::StaticVerifier`:
BIP-340 + envelope shape: kind 7411, one-letter tags, `c` ≤ 64 bytes, canonical content,
`created_at ≤ received_at + 900 s`); `Verification::Custom(Box<dyn Verifier>)`;
`Verification::IdOnlyForTests` (ids and shape only, frames `verified = 0`). `system_signer`
gives the log the service key so its reactions are signed. Test (h) runs the strict path end to end,
test (i) the re-verification of unverified frames on open.

## 5. Reads

- `read(node)` — one point read of `node_state` (+ one per `blocked_by` entry, + `meta/project_state`
  for the params): `ready` and `claimable` (the policy's `claimable_states`,
  gates, closed, goals; a blocker without a `node_state` entry blocks — fail closed; external
  blockers from `ref.set{blocked_by}`).
- `events(after_seq, filter)` — range over `events`, or over `events_by_node` /
  `events_by_project` when the filter names one (keys whose length is not `id + 8` are skipped:
  the range also spans ids that extend the asked id by 8+ bytes); `types` filters in the scan (scan window
  ≤ 10 × page); page ≤ 1000. `next_after_seq` is the last seq scanned, `head_seq` the head at
  read time; `next_after_seq < head_seq` means more may follow.
- `expired_claims(bound_ms)` — range `claims_live[.. bound_ms]`, ≈ 0.3 µs per live claim.
- **Goals** — point reads of `node_state` through `NodeStateLookup` (the log's
  `goals::NodeLookup`, any thread, no LRU, read errors latched), never a scan:
  - `goal_status(goal, now_s)` → the goal's derived fields (`progress`, `served_work`,
    `measures_status`, `measures_met`, `horizon_elapsed_permille`, `at_risk`, equal to the
    snapshot's) plus `node_reads`. Cost: 1 + |`served_by`| + their descendants — on the fixture 5
    reads for a narrow goal and 22 for one served by the top epic, of 31 nodes. A goal served by a
    huge epic reads that epic's subtree on every call; cache the result per head if that matters.
  - `rank_key(node)` → `next()`'s key (severity, goal weight, transitive unblock count, age, id).
    Cost: the node, ≤ 4 ancestors, the goals they serve, and the nodes downstream over `blocks`.
  - `capabilities().goals = "native"`, `tier = "oss"`, `projected_kinds` = every node kind.
- **`claim_next(pubkey, filter, sign)`** and **`reserve_next(pubkey, filter, ttl)`**: jobs of the
  writer. Candidates = open, non-goal, unclaimed,
  ungated nodes in a claimable state: an in-memory set built on the first call by one `node_state`
  scan and kept current from every committed batch (dropped when a batch changes the project
  header). Each group-committed batch ranks them once (`goals::rank_key`); each `claim_next` of the
  batch takes the first entry still claimable for the caller in the batch view, filtered and not
  reserved for another key, calls the caller's `sign(node)` and stages the signed `claim.taken`
  into the same batch — so concurrent callers never get the same node and the claims share the
  batch's fsync. `reserve_next` records `{node, pubkey, until_ms}` (default 5 s) in the writer's
  memory instead; a committed claim on the node or the TTL ends it; it is never authority.

`sweep(now_ms, signer)` scans `claims_live` up to `now_ms`, builds one `claim.expired` system
event per lapsed claim (`client_id = expired:<first 56 hex of the claim id>` — the envelope caps
`c` at 64 bytes —, `e` tag = claim id, content `{claim, lease_until (s), swept_at (s)}`), lets the service's signer closure sign it, and appends
it through the normal validated path. The log re-validates against the **receipt time**
(`received_at >= lease_until`), so a sweep clock ahead of the wall clock yields `stale_expiry`
rejects, which `sweep` drops silently (the claim changed, or the clock lied). Exactly one
`claim.expired` per lapsed claim: after the batch commits the node's claim is gone from
`claims_live`. Test (e). Run it every `policy.claim.sweep_s` (60 s).

**`idem` retention.** The window is a validation rule in the log (`Log::idem_retention_s`
from `StoreConfig::idem_retention_days`, default 30): an entry written at W is live while a new
event's `received_at < W + retention`; then the client id is free for a different event, and an
exact resend is still answered as one through `event_by_id` while the event is hot. Compaction is
garbage collection only: `compact_idem(now_ms)` scans `idem` on the calling thread and sends the
entries that have been expired for at least `IDEM_COMPACTION_GRACE_S` (1 h; a receipt clock that
steps back by less never meets a removed live entry) to the writer in chunks of 4 096 as
compare-and-delete jobs, each its own batch after the append batch of its round (an entry a newer
event took over since the scan is kept). `sweep` runs it on its first call after open and then at
most once per `idem_compaction_interval` (default 1 h).

The service key is the only key the service holds; the store never sees it (closure).

## 7. Shipping (logical log shipping)

Every `ship_interval` (10 s suggested) the shipper takes a `db.snapshot()` and streams
`events[checkpoint+1 ..= head]` into segments:

- `seg-<first:012>-<last:012>.evlog.gz` — gzip of frames `seq u64 BE ‖ len u32 BE ‖ record`
  (record = the exact `events` value). gzip ≈ 2.7× on hex-heavy JSON (benchmark).
- `seg-….json` — manifest `{format: "evlog/2" (v1 still read), first_seq, last_seq, count, bytes, sha256,
  compression, compressed_bytes, created_at_ms}`; `sha256` covers the uncompressed frames.
- `CHECKPOINT` — last shipped seq (operator convenience; the manifests are the truth).
- `policy-<sha256 hex>.json` — the store's recorded policy document, written once per digest
  before the first manifest that names it (`policy_digest`).

Order: segment PUT → manifest PUT → `CHECKPOINT` PUT → local `meta/ship_checkpoint` (through
the writer, so it is ordered with appends). A crash before the local checkpoint re-ships an
overlapping range; restore skips `seq ≤ head`. `max_segment_events` (200 K) bounds the RAM one
segment takes (built in memory before the PUT); a longer gap ships as several segments per call.

**Restore** (`ship::restore`): list manifests, require a prefix-complete set (first starts at 1,
no gaps), download + verify each digest, re-admit every frame through the log's full validation
(`Log::stage_replay`: signature under the configured verifier, every validation rule, reactions
off — the segments come from outside the process, so they are not trusted like local frames),
re-insert the frames verbatim and write every index with the live writer (ids recomputed, seq
contiguity enforced), set `ship_checkpoint = head`. When the manifests name a policy, the restore
replays under that document and records it (§9.1). The target directory must be empty. Test (d):
50 K events in 3 segments, `events`, all indexes and `node_state` byte-identical; benchmark: 1 M
events restore ≈ 35 s on 2 vCPU (30 K ev/s).

**fjall's own files are never shipped** (private format, rotated by background threads, no
checkpoint API). The data volume is a cache of the shipped log plus the un-shipped tail.

**RPO / RTO.** RPO = `ship_interval` (losing the volume loses at most one interval of acked
events). RTO = restore time ≈ 35 s per 1 M events + process start. For RPO 0 see open question 2.

**S3-compatible object storage settings** (`--features s3`, `object_store::aws::AmazonS3Builder`):

| setting | value |
|---|---|
| endpoint | `https://objects.example.com` (the provider's S3-compatible endpoint) |
| bucket | one per environment, e.g. `sharedcontext-logs`; prefix `tenants/<tenant>/log/` |
| region | `auto` |
| credentials | an access key with object read and write scoped to the bucket, via `SHIP_ACCESS_KEY_ID` / `SHIP_SECRET_ACCESS_KEY` (secret store, never in config) |
| addressing | path-style (`with_virtual_hosted_style_request(false)`) |
| object lock / lifecycle | none on `log/` (append-only by convention); optional lifecycle rule that expires nothing |
| compaction | optional daily job: concatenate segments into `full-<to>.evlog.gz` and delete the small ones; restore works from any prefix-complete set |

Local filesystem (`object_store::local::LocalFileSystem::new_with_prefix(dir)`) and
`object_store::memory::InMemory` are used in tests and the example.

## 8. Sizing

- ≈ 1 KB per event on disk all-in (event JSON ≈ 780 B; indexes ≈ 25 %, `idem` the largest at
  6 %); LZ4 saves almost nothing on hex JSON.
- `node_state` ≈ one `NodeState` JSON per node, rewritten on every batch that touches the node;
  nodes with thousands of notes make this the dominant write — a cap on `notes` kept in the fold
  (or summarizing) is a lever on the log's side.
- **Memory is not a function of the log length.** fjall block cache (`cache_size_bytes`, 64 MiB)
  + memtables (bounded by `max_journaling_bytes`, 64 MiB, and the per-keyspace caps:
  `events_memtable_bytes` / `node_state_memtable_bytes`, 16 MiB each) + the writer's `node_state`
  LRU (`node_cache_bytes`, 16 MiB serialized) + one staging batch (≤ `max_events`) + the project
  header, registry versions and one entry per live claim + one shipping segment while it is built.
  Measured (this VM, release): 300 K events, 4 writers, `SyncAll` — **peak RSS 144 MiB** (before
  the log validated against the store: 909 MiB; ≈ 3 KB per event resident), 528 MiB including page
  cache under a 4 GiB cgroup (before: 1,550 MiB). Test (m1) asserts < 400 MiB.

## 9. Operational notes

- **A volume ≥ 2× the expected log size** (compaction headroom plus up to 512 MiB of not-yet-evicted
  journals).
- **Journal and memtables.** fjall replays its journals on reopen for every memtable not yet
  flushed. `max_journaling_bytes` (default 64 MiB, fjall's minimum) makes fjall flush the memtables
  that pin the oldest journal once the journals reach it; at fjall's default (512 MiB) the index
  keyspaces — tens of bytes per event, never filling a 64 MiB memtable — pinned every journal and
  a 300 K-event reopen replayed ~0.5 GB. `events_memtable_bytes` and `node_state_memtable_bytes`
  (16 MiB each) cap the two big writers. Larger values mean fewer flushes but slower reopen and
  more RAM.
- **Tail latency.** Max batch latency hit 0.6–1.3 s on 2 vCPU under flush/compaction (p99 was
  < 12 ms). Tune `cache_size_bytes`, `max_write_buffer_size`, fjall `worker_threads` on the real
  machine shape; a stalled append delays an MCP ack by that much.
- **Durability is per batch**: never lower `durability` below `SyncAll` in a service. `Buffer`
  survives a process crash but not power loss; it is for tests and bulk loads that are re-runnable.
- **Rate limits** (`actors.*.limits.events_per_min`, token bucket on `received_at`) are the log's
  in-memory state, the only per-key state it keeps; after a restart every bucket starts full.
  Bulk loads need a policy with the limit raised (the tests use `testkit::policy()`).
- **Reopen after a crash** is automatic (fjall journal recovery, then the O(meta) open: the batch
  that carried the events also carried `meta/fold`). A `Corrupt` error on open (seq gap, id
  mismatch on a rebuild, an unverified frame that does not verify, `claim_by_node` naming a node
  without a claim) means the directory is damaged: restore from the shipped log.
- **Operator checks.** `check_node_state()` re-folds the whole log (fold-only, nothing kept but the
  fold) and compares every derived artefact with it — O(events), not for the hot path.
  `verify()` walks the keyspaces without the log. `verify_history()` re-verifies every signature and
  role under the per-seq registry versions. `repo_flags()` scans
  `node_state` for the changes whose `pr` names another repository than the one they resolved to,
  which a single-repo log's migration leaves on the primary; a flag is not a failure
  (`tests/store/multi_repo_migration.rs`). `sharedcontext-store-check <dir> <acked> [--policy <file>]`
  runs the first two (and reports `repo_flags`) after a crash or power-loss test, under the policy the store was written with
  (§4: `--policy`, else `meta/policy`, else the test policy for a store that records none). Each
  frame's policy version hashes the policy document, so a check under another document fails
  on every frame: that is reported as `policy_ok: false` (exit 3, `node_state_ok: null`), not as a
  derived-state failure. `scale --print-policy` writes a scale run's policy for a store kept
  before `meta/policy`. The rules: §9.1.
- Record every operational change to a live store in the operator's own change log.

### 9.1 The store's policy record

- **The store records its policy document** (`meta/policy`, JSON) at the first open of an empty
  store, and never later: a store created before the key keeps none rather than one guessed by
  whichever opener came next (a checker's, say). No format bump: older binaries ignore the key.
- **An open under a policy other than the recorded one is reported, not refused**
  (`OpenReport::policy == Differs`, and one warning line on stderr from every open, `open`
  included), unless the opener asks for a refusal (`refuse_policy_mismatch()`, which the service
  uses under its `production` profile); `policy_from_store()` adopts the recorded one. The check
  fails such a store on its policy versions in any case.
- **The checker's policy:** `--policy <file>`, else the recorded one, else the test policy. A
  mismatch is `policy_ok: false`, exit 3: a recorded policy other than `--policy` is refused at
  open (`refuse_policy_mismatch`), before any derived state is loaded or rebuilt; a frame whose
  policy version differs from the replay's (no record, no flag) is found by the check. Both give
  `node_state_ok: null` (the check counts the other issues); lost or torn events keep exit 1 and
  win over it.
- **`scale --print-policy`** prints the policy a scale run opens its store with (same agents and
  seed), so a store kept before the store recorded its policy can be checked with `--policy`.
- **A restore records the shipped policy, never the opener's.** `restore` (§7) opens its empty
  target without writing the opener's policy: the frames were written under the source's. When
  the manifests name a policy digest, the restore replays under the shipped document
  (`policy-<hex>.json`) and records it, but only when it is the restorer's own policy or the
  restorer pins its digest (`restore_pinned`). A manifest without one (a store that records no
  policy, or an older shipper) restores with none recorded: the store reads `not_recorded`, as a
  store from before `meta/policy`, and is checked with `--policy`.

## 10. Test list

| test | file | what |
|---|---|---|
| (a) `a_append_read_events_round_trip` | `tests/store/store.rs` | append → read → events paging, filters, rejects, reopen |
| (b) `b_idempotent_resend_writes_nothing` | `tests/store/store.rs` | resend returns the original seq/id, no keyspace grows, survives reopen |
| (c) `c_sigkill_three_times_no_acked_loss_no_torn_events` | `tests/store/crash.rs` | child process appends with SyncAll, SIGKILL ×3, reopen, verify |
| (d) `d_ship_three_increments_restore_equal` | `tests/store/ship.rs` | 50 K events, 3 segments, restore, byte equality of events/indexes/node_state |
| (d2) `d2_restore_refuses_tampered_segment_and_nonempty_target` | `tests/store/ship.rs` | digest check, non-empty target |
| (e) `e_sweeper_emits_one_expired_per_lapsed_claim` | `tests/store/store.rs` | sweeper |
| (f) `f_node_state_rebuild_on_open_matches_incremental_cache` | `tests/store/store.rs` | cache rebuild |
| (g) `g_group_commit_eight_writers_unique_contiguous_seqs` | `tests/store/store.rs` | group commit |
| (h) `h_strict_verification_signed_events_and_signed_sweep` | `tests/store/store.rs` | strict BIP-340 path: signed clients, signed sweep, `verified = 1`, strict reopen reads no event, `verify_history()` |
| (i) `i_open_trusts_verified_frames_and_reverifies_unverified_ones` | `tests/store/store.rs` | `verified = 0` frames re-verified under `Strict` on the O(meta) path and on a rebuild; placeholder signatures refused; `verified = 1` never re-read |
| fixture | `tests/store/fixture_replay.rs` | the signed fixture through the store (strict, system key, virtual clock; default and 1-byte LRU; reopen mid-scenario): log byte for byte, every negative at its position, the fold's snapshot (`expected-state.json`) from `node_state` + `meta` (incl. `folded_at`); goals: `goal_status` equals the snapshot's goal fields with fewer reads than nodes, `rank_key` of every node equals the log's |
| idem | `tests/store/idem_retention.rs` | value = id ‖ time; expiry frees a client id while an exact resend stays a resend; compaction removes only rows expired past the grace and keeps live ones; the sweeper's first run and interval; `None` / 30-day default / `Some(0)` refused; rows written before idem retention dated at the first open; a log that reused a client id restores under a longer window |
| (m1) `m1_peak_rss_300k_events_4_writers_under_400_mib` | `tests/store/scale.rs` | 300 K events, 4 writers, `SyncAll`, child process `sharedcontext-store-membound`: VmHWM < 400 MiB |
| (m2) `m2_reopen_without_replay_and_a_forced_rebuild_streams_once` | `tests/store/scale.rs` | same store: reopen reads no event and takes < 1 s; forced rebuild streams once (`events_read == head`), entries equal, `check_node_state` empty |

### 10.1 Hardware tests (run on an aarch64 macOS workstation, 2026-10-24)

**Power loss: PASS.** LazyFS (commit `fa7d32e`) under Docker in Colima (aarch64, Virtualization.Framework). LazyFS keeps written-but-unsynced data in its own cache and `lazyfs::clear-cache` drops it, as a power cut would. Each run: `sharedcontext-store-crashwriter` appends with `SyncAll` and prints every ack, SIGKILL after 3–7 s, clear the cache, reopen with `sharedcontext-store-check` (replay, integrity walk, `node_state` check).

| run | acked | recovered | unacked but committed | integrity |
|---|---|---|---|---|
| sync1 | 6,729 | 6,730 | 1 | ok |
| sync2 | 22,528 | 22,528 | 0 | ok |
| sync3 | 37,453 | 37,454 | 1 | ok |
| sync4 | 57,516 | 57,517 | 1 | ok |
| sync5 | 74,320 | 74,321 | 1 | ok |
| control (`--buffer`: ack before fsync) | 27,284 | 0 | 0 | ok (empty) |

Every acked event survived on every SyncAll run; the control lost all of its acked events, so the harness bites. Reopen of the 74 K-event store: 2.8 s (replay through core, before the log validated against the store's state; the open is now O(meta)). Harness: a LazyFS container plus a small driver script (not in this repository), binaries `sharedcontext-store-check`, `sharedcontext-store-crashwriter --buffer`.

## 11. Open questions

1. ~~**Power-loss test.**~~ Done 2026-10-24 on LazyFS (§10.1): PASS, control bites. A real
   VM reset on the target block device (EBS, NVMe) is still worth one run before you rely on it.
2. **Ack-after-ship option** (RPO 0 for a lost volume): ack only after the segment PUT (≈ 100–300 ms
   per ack, or an async "shipped watermark" exposed to clients). Not built; open to proposals.
3. ~~**The log's RAM**~~: done 2026-10-24. The log validates against `FjallState`; open is O(meta) when
   `meta/fold` is current, else one streaming rebuild; resident memory is bounded by configuration
   (§8), not by the log.
4. **Multi-tenant density**: one process per tenant vs many databases in one process; the
   storage result is the same.
5. **`node_state` write amplification** on note-heavy nodes (§8).
