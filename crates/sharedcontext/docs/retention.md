# sharedcontext::retention

The retention tier of the fjall store: recent history stays in fjall, and older segments go to the
object store as columnar files. Agents write about 1000× the ticket volume of people, so the hot
store has to stay bounded. This module moves the events of old, closed nodes out of the hot
keyspaces into verified segments. Reads still find those events.

## Format: Parquet v1, the record format

- **Segments are Parquet** (`parquet` v1, `ParquetV1`), with pinned writer settings and a
  manifest. `ParquetV1` is behind the cargo feature
  `parquet`, which is on by default, and it is the default format whenever the feature is on.
- **JSONL is kept only for debugging and as the fallback without the feature**
  (`--no-default-features`): `jsonl` v1, one `{"seq","received_at_ms","verified","event"}` object
  per line, uncompressed.
- **Vortex, if it is ever added, is a rebuildable cache** built from the Parquet segments. It is
  never the archive of record.
- **Formats sit behind a trait** (`SegmentFormat`), registered with the reader (`Formats`; the
  default holds every compiled format).
  - Every manifest and every segment record carries `format` and `format_version`; the reader picks
    the decoder from them. JSONL segments written earlier and Parquet segments written later sit in
    one archive (tested).
- **`SegmentSink` is put/get by key, plus a digest.** It also has `list` and `delete`. There are two
  implementations:
  - `LocalDirSink`: writes a temporary file, fsyncs it, renames it into place and fsyncs the
    directory.
  - `ObjectStoreSink`: any `object_store` backend, the same crate the store's shipper uses. The
    tests run it against the in-memory backend; S3-compatible buckets need the store's `s3`
    feature.

### Schema (`parquet` v1)

One file per segment, one row per archived event in seq order, one row group.

| # | column | type | null | encoding |
|---|---|---|---|---|
| 0 | `seq` | u64 | no | DELTA_BINARY_PACKED |
| 1 | `received_at_ms` | u64 | no | DELTA_BINARY_PACKED |
| 2 | `id` | 32-byte fixed binary | no | PLAIN |
| 3 | `pubkey` | 32-byte fixed binary | no | PLAIN |
| 4 | `kind` | u32 | no | DELTA_BINARY_PACKED |
| 5 | `created_at` | i64 | no | DELTA_BINARY_PACKED |
| 6 | `type` | utf8 | no | dictionary |
| 7 | `node` | utf8 | yes | dictionary |
| 8 | `project` | utf8 | no | dictionary |
| 9 | `client_id` | utf8 | yes | DELTA_LENGTH_BYTE_ARRAY |
| 10 | `tags_json` | utf8 | no | DELTA_LENGTH_BYTE_ARRAY |
| 11 | `content` | utf8 | no | DELTA_LENGTH_BYTE_ARRAY |
| 12 | `sig` | 64-byte fixed binary | no | PLAIN |
| 13 | `frame` | binary | no | DELTA_LENGTH_BYTE_ARRAY |

- **`frame` is the authority.** It holds the exact bytes the hot store held. Reads decode the
  records from it, so verification stays byte-identical with the hot store.
- **The other columns are for queries and pruning.** They are taken from the frame, and the
  archiver checks every one of them against the frame before the tombstone
  (`SegmentFormat::verify_object`).
- **v1 refuses events it cannot hold exactly**: an `id`, `pubkey` or `sig` that is not hex of the
  column's width (placeholder signatures), or a missing `type` or `project` tag. Such a store
  archives as `jsonl`. Every event of a `Verification::Strict` store fits.

### Pinned writer settings

| setting | value |
|---|---|
| writer version | 2 (data page v2) |
| codec | zstd level 3, every column |
| row groups | one per segment, at most 10 000 rows (the segment cap); `encode` refuses more |
| data pages | 256 rows (write batch 256), at most 1 MiB; dictionary pages at most 1 MiB |
| dictionary | on `type`, `node` and `project` only |
| encodings | as in the schema; for the dictionary columns, DELTA_LENGTH_BYTE_ARRAY is the fallback |
| statistics | page level on every column: chunk and page statistics, plus the page index (column index and offset index); min/max truncated at 64 bytes; none in page headers |
| bloom filters | none |
| sort order | `seq` ascending, declared in the row-group metadata |
| `created_by` | `sharedcontext-retention parquet v1`, so files embed no library build string |
| Arrow schema | not embedded (no `ARROW:schema` key) |
| key-value metadata | exactly `format` = `parquet`, `format_version` = `1`, `segment_id`, `first_seq`, `last_seq`, `policy_hash` |

- **Set in code, every one.** The values are constants in `src/retention/parquet_v1.rs`
  (`writer_properties`). Every library default that shapes the bytes is set explicitly, so an
  upgrade of the `parquet` crate cannot change them through its defaults.
- **The manifest carries them.** It names `format: parquet` and `format_version: 1`, and its
  `writer` field holds the pinned set (`WriterSettings`). JSONL manifests have no `writer` field.
- **They are checked.** `check_object(format, manifest, bytes)` requires all of the following:
  - the manifest names this format and version;
  - its writer settings equal the set this build pins;
  - the footer agrees with both: version 2, `created_by`, the exact key-value metadata, the schema,
    the row count, one row group of at most 10 000 rows, the `seq` sort order, zstd on every chunk,
    statistics and page index on every chunk, a dictionary on exactly the three columns, the pinned
    encodings, and no bloom filter.

  The archiver runs it on the read-back before every tombstone. The reader checks the footer
  against the segment record every time it fetches an object. Parquet does not record the zstd
  level, so only the manifest states it.
- **Digests are reproducible.** The same records give the same bytes (tested). The crash tests
  also compare segment digests across a crash and a re-run, under both formats.

### Reads

- **A full segment** reads the `seq` and `frame` columns and decodes the records from the frames.
- **A by-node read** (`ParquetV1::read_node`, `NodeRead::Pruned`) works in three stages:
  1. The row-group statistics on `node` (min, max, null count) skip a segment that cannot hold the
     node.
  2. The page index (per-page min/max and row offsets) selects the pages that can.
  3. A row filter over the decoded `node` column picks the rows. The column is read
     dictionary-typed, so the comparison runs once per dictionary value. `frame` is then decoded
     only for the pages that hold those rows.

  `NodeRead::ColumnFilter` skips the statistics and the page index and filters the whole decoded
  column. The Arrow reader of the `parquet` crate has no dictionary-page filter; the
  dictionary-typed comparison is the closest it offers.
- **In the reader**, `events_by_node` and `events` with a node filter first use the decoded-segment
  cache.
  - On a miss they take the format's selective read (`SegmentFormat::decode_node`). They then keep
    the checked object in a second LRU (4 objects), so the next by-node read of that segment skips
    the fetch and the digest.
  - The seqs that come back must equal the archive index's seqs for that node and segment.
  - JSONL has no selective read: it decodes and caches the whole segment, as before.

## Design

```
        plan            1 data object     2 manifest           3 read back, verify       4 ONE fjall batch, SyncAll           5 mark done
hot ──► eligible ──►    arc-N.parquet ──► arc-N.manifest  ──►  digest + length, footer ──► remove events, event_by_id,     ──► m‖N = done
store   seqs, cut       (put = durable)   .json                vs manifest, every frame   events_by_node, events_by_project;
        in segments                                            byte-identical, columns    write archived rows + m‖N = tombstoned
                                                               vs frames, ids, BIP-340
```

- **Kept hot for archived events:**
  - `node_state`: the folded state stays exact, so `read`, `next`, goals and claims are unchanged.
  - `idem`: replay safety, for the idem window (30 days by default). While the entry is live, a
    different event that reuses an archived event's `(pubkey, client_id)` is rejected `duplicate`
    and an exact resend is answered `new: false` (nothing appended). After the window the client
    id is free and the sweeper compacts the row.
  - Claims, `meta`, blobs and rejects.
  - The highest seq. Open's O(meta) fast path compares it with `meta/fold`.
- **The archive index:** the store keyspace `archived`, written in the same batch as the
  tombstones. It holds four kinds of row:
  - **runs** `r‖first → last‖segment`: maximal runs of consecutive archived seqs;
  - **per-node rows** `n‖node‖0xFF‖segment → seqs`;
  - **an id-prefix index** `i‖id[0..8]‖seq`;
  - **segment records** `m‖segment → JSON`: format, digest, count, state.

  The layout is documented in `sharedcontext::store::retention`.
- **Read-through (`ArchiveReader`):**
  - `get_event(id)`, `events_by_node(node)` and `record(seq)` look in the hot store first, then
    in the archive.
  - `events(after_seq, filter, mode)` follows the port's paging contract, with two modes:
    - `ArchivedMode::Skip`: the hot store only (live projections tailing new events).
    - `ArchivedMode::Include`: archived seqs merged back in seq order (replays, rebuilds,
      audits).
  - `for_each_frame(after_seq, f)`: the merged log as store frames.
  - Segments are fetched whole and checked against the digest in their record. The format that
    record names then checks the object's own metadata, decodes it, and the result is kept in an
    LRU cache (4 segments by default).
  - By-node reads of an uncached segment use the format's selective read and keep the checked
    object (see Reads above).
  - The merged stream stays consistent while an archive runs. The hot side reads a database
    snapshot taken first; archive runs are read after it. A seq tombstoned in between therefore
    shows up on both sides (it is emitted once) and never on neither.
- **Checks:** `verify_with_archive`, `check_node_state_with_archive`, `fold_with_archive` and
  `snapshot_with_archive` walk segments + hot. The store's own checks:
  - `FjallStore::verify()` and `check_node_state()` fail with `seq gap` at the first archived
    seq and name the segment.
  - `FjallStore::verify_with(&SegmentFrames::new(sink))` and
    `check_node_state_with(Arc::new(SegmentFrames::new(sink)))` walk hot + archived
    (`tests/retention/store_checks.rs`).
  - The store's rebuild on open (a stale `meta/fold`, a `NODE_STATE_VERSION` bump) folds the
    archived seqs when it is given `StoreConfig::archive(Arc::new(SegmentFrames::new(sink)))`;
    without it, such a rebuild fails `seq gap on open` and names the segment
    (`tests/retention/rebuild.rs`).

### Policy (`RetentionPolicy`, serde, unknown fields refused)

| field | default | meaning |
|---|---|---|
| `archive_after_days` | 30 | A closed node is archived once its close **and** its last hot event were received this long ago. |
| `keep_open_nodes` | `true` | Never archive events of open nodes, of nodes with a live claim or an open gate, or of open goals. `false` is refused for now. |
| `keep_last_events_per_node` | 0 | A closed node's newest N hot events stay hot. |
| `keep_referenced_by_open` | `true` | A closed node stays hot while an open node links to it, or it links to an open node. Links that count: every edge kind (`serves` and `blocks` included), `blocked_by`, `served_by`, a change's `for[]`, an issue's linked changes, split and merge. Parent/child does not count. |
| `watermark.require_shipped` | `true` | Archive only seqs at or below the ship checkpoint. Every archived event is then also in the disaster-recovery segments, and the shipper never meets a gap. |
| `watermark.min_hot_tail` | 10 000 | The newest N seqs are never archived. Must be ≥ 1. |
| `watermark.max_seq` | none | Operator cap on the highest seq a run may archive. |
| `limits.max_events_per_segment` | 10 000 | Each segment is its own write, verify and tombstone batch. Bounds memory and the cold read-through fetch. At most 10 000 with `parquet` v1 (one row group per segment): a run refuses a larger value. |
| `limits.max_events_per_run` | 200 000 | Cap per run; the rest waits for the next run. |

**Per-event rule.** The node rules above make an event a candidate. It is archived only if no
event that stays hot references it through an `e` tag. This rule applies transitively: an event
kept because of it keeps what it references in turn. Candidates past the per-run cap count as
staying. Project-level events (no `n` tag) never leave the hot store.

`policy_hash()` (`sha256:` over the policy JSON) is written into every manifest.

## Crash-safety argument

Every step is idempotent, and the tombstone batch is the single commit point.

| crash after | state | the next run (`recover`, then plan) |
|---|---|---|
| data object put | object, no manifest, no `m` row | Deletes the objects numbered ≥ the next free segment number (never committed), re-plans, and writes under the same number. |
| manifest put | object + manifest, no `m` row | same |
| verify | same | same |
| tombstone batch | `m` row `tombstoned`; the events are gone from the hot keyspaces in the same atomic batch | Re-checks the object's digest and length and that the manifest exists, then marks the segment `done`. The plan no longer sees those events. |
| mark done | finished | nothing to do |

- **One atomic batch.** One fjall batch (`SyncAll`) removes the events and writes the segment
  record. "Events tombstoned without a segment" and "a segment record without tombstones"
  therefore cannot happen.
- **Durability of each step:**
  - Sink puts are durable when they return: `LocalDirSink` fsyncs the file and the directory, and
    an object store acknowledges the PUT.
  - The tombstone batch and the done marker are `SyncAll`.
  - Recovery reads segment records only from fjall.
- **No orphan can shadow a committed segment.** Segment numbers are `max(committed) + 1`, so an
  uncommitted number is always reused.
- **Two guards in `tombstone_batch` keep the hot store consistent:**
  - It refuses an already-committed segment number.
  - It refuses a node whose `folded_to_seq` moved since planning (re-run instead).
- **The tests prove it** (`tests/retention/crash.rs`). They inject a failure after each of the four steps,
  on the first and on the last segment of a three-segment run, then reopen the store and re-run.
  A second test kills a child process with `abort()` right after each step: no destructor runs
  and fjall is not closed. In every case the end state matches a clean run exactly: the same
  archived seqs, the same segments (digests compared), no orphan objects, and both checks green.

## Metrics

**Release build, one run, 2 vCPU / 7 GB cloud VM.**
`cargo run --release -p sharedcontext --example retention_bench -- 100000` builds the same
log once per compiled format, archives it, and measures it.

- **The log:** 100 001 events, half of them in closed nodes older than the window: 5 000 closed
  nodes × 10 events, 5 000 open nodes × 10.
- **Archived:** 50 000 events in 5 segments of 10 000, holding 25.6 MiB of frames (537 B each).
- **Sizes** are fjall `disk_space` after `compact_hot`.
- **Pruning is at its best case here.** Each node's events are contiguous in this log. In an
  interleaved log the page index keeps more pages; the unit test, which interleaves nodes, keeps
  about half of them.

| measure | JSONL v1 | Parquet v1 |
|---|---|---|
| **segment bytes per event** | **598 B** (28.5 MiB) | **244 B** (11.6 MiB) |
| **archive throughput** | **10 700 events/s**: 4.66 s = plan 0.51, write 0.49, verify (BIP-340 included) 3.05, tombstone 0.53 | **10 400 events/s**: 4.79 s = plan 0.42, write 0.61, verify 3.15, tombstone 0.53 |
| **full-segment read**, cold: fetch, digest, check, decode 10 000 events | **p50 37.6 ms**, p99 50.3 ms | **p50 36.1 ms**, p99 39.6 ms |
| decode only, in memory, 10 000 events | p50 25.0 ms | p50 26.5 ms |
| **by-node lookup, cold** (10 archived events, nothing cached) | **p50 37.0 ms**, p99 57.4 ms: whole segment | **p50 2.53 ms**, p99 3.37 ms: selective read |
| **by-node lookup, cached** (the same node again) | **p50 91 µs**, p99 177 µs: decoded segment | **p50 436 µs**, p99 869 µs: selective read of the cached object |
| by-node read of one in-memory segment, **pruned** (statistics + page index) | n/a | p50 343 µs, p99 447 µs; 1 of 40 `node` pages read |
| by-node read of one in-memory segment, **column filter** (whole `node` column) | n/a | p50 486 µs, p99 3.03 ms |
| **hot log + indexes after the archive** (compacted) | **33.8 → 16.5 MiB** | **33.8 → 16.5 MiB** |
| database tables, journal excluded | 62.6 → 46.2 MiB; kept: idem 4.3, archive index 0.96, node_state 24.4 | the same |
| `get_event` p50: archived cold, archived warm, hot | 36.7 ms, 16 µs, 12 µs | 34.8 ms, 16 µs, 12 µs |
| by-node lookup with the decoded segment cached | p50 46 µs | p50 44 µs |
| `events()` full scan, `Include` | 100 001 events in 0.60 s | 100 001 events in 0.62 s |
| full replay: segments + hot → fold-only snapshot | 3.28 s (30 500 events/s) | 2.60 s (38 500 events/s) |

- **Parquet segments are 2.45× smaller than JSONL** and less than half the size of the raw
  frames, even with the extracted columns stored next to `frame`.
- **Archiving costs about the same.** BIP-340 verification dominates both runs; the Parquet write
  and the column check add about 0.2 s per 50 000 events.
- **A full-segment read costs the same.** Both decode 10 000 event JSONs; Parquet's zstd is cheap
  next to that.
- **A cold by-node lookup is 15× faster on Parquet.** Most of its 2.5 ms is the whole-object fetch
  and digest (see Range reads under Production gaps). A cached one is slower than JSONL's, because
  Parquet caches the object, not the 10 000 decoded records.
- **The hot store does not depend on the format.**

**Debug build, 50 000 events, both formats** (`tests/retention/replay.rs`, printed with `--nocapture`).
Half of the log is archived. In both formats the fold rebuilt from segments + hot is
byte-identical to the original fold (`snapshot_json`), and so is the merged log (sha256 over every
frame).

| measure | JSONL v1 | Parquet v1 |
|---|---|---|
| log | 50 001 events loaded in 16.0 s (Strict verification, signed) | 16.8 s |
| archive run, 3 segments | 25 000 events in 6.85 s, **3 650 events/s**: plan 0.92 s, write 1.29 s, verify 3.84 s, tombstone 0.75 s | 7.84 s, **3 190 events/s**: plan 0.94 s, write 1.64 s, verify 4.55 s, tombstone 0.66 s |
| segment bytes | 12.8 MiB of frames → 14.3 MiB | 12.8 MiB of frames → 5.8 MiB |
| hot log + indexes, after compaction | **16.87 MiB → 8.20 MiB**; idem 2.14 MiB, archive index 0.47 MiB | the same |
| `get_event`, archived | cold p50 115 ms, p99 169 ms; warm p50 33 µs; hot 23 µs | cold p50 70 ms, p99 109 ms; warm p50 33 µs; hot 19 µs |
| full replay: segments + hot, fold-only | 50 001 events in 4.40 s | 3.71 s |

## Store primitives (`sharedcontext::store::retention`, additive)

| function | purpose |
|---|---|
| `tombstone_batch(&TombstoneBatch)` | Removes the seqs from `events`, `event_by_id`, `events_by_node` and `events_by_project`, and writes the archive rows and the segment record, in one `SyncAll` batch. It refuses: empty or unsorted seqs, the highest seq, node-less events, seqs not hot, a segment number already committed, and a moved node. |
| `archived_segment_of(seq)`, `is_archived(seq)` | Looks up the run that covers a seq. |
| `archived_runs(from, limit)` | Runs in seq order, for the merged stream. |
| `archived_node(node)` | A node's archived seqs, per segment. |
| `archived_id_candidates(id)` | Id-prefix lookup, to be confirmed against the segment. |
| `archived_segment_records()`, `archived_segment_record(n)`, `update_archived_segment_record(n, b)` | Segment records, which recovery uses. |
| `compact_hot()`, `hot_size()` | Flushes and major-compacts, and reports bytes per keyspace (for measurement and operators). |

The module doc says how `verify()`, `check_node_state()` (and their `_with` variants), rebuild and
shipper treat archived seqs.

## Design choices

- **The record format is Parquet** (`parquet` v1). It is written with pinned settings, which the
  manifest repeats and the reader checks against every footer; `frame` is the authority. JSONL
  (`jsonl` v1) stays only for debugging and as the fallback without the `parquet` feature. Vortex,
  if it is ever added, is a rebuildable cache and never the archive of record. From
  `src/store/ship.rs` the archive keeps the sha256-hex digest, "data object first, manifest
  second", the store frame codec and `object_store` as the backend.
- **A segment is ≤ 10 000 events in seq order**, not grouped per node. Replays read segments in
  sequence, and a node's events may span two segments. Each segment is its own verify + tombstone.
- **A node qualifies** when it is closed, has no live claim and no open gate, and both its close
  and its last hot event are older than the window. Recent activity on a closed node, such as an
  adapter's `external.state_changed`, keeps it hot.
- **Parent/child links do not pin a node.** Epics are never closed (`policy_forbids`) and their
  status comes from the children's `node_state`, which is kept. Counting the link would keep every
  epic's children hot forever. Every other link the fold records does pin.
- **`e`-tag references are applied per event, transitively.** Candidates past the per-run cap
  count as staying, which is conservative.
- **`keep_open_nodes = false` is refused.** Archiving the old events of open nodes needs rules for
  what `node_state` points at (the claim event, an open gate).
- **`require_shipped` is on by default**, so archived ⊆ shipped. `min_hot_tail` defaults to 10 000
  and must be ≥ 1, because the head frame anchors the O(meta) open.
- **The archive index lives in a new store keyspace**, `archived`: runs, node rows, 8-byte
  id-prefix rows and segment records. `event_by_id` is tombstoned too, so an exact resend of an
  archived event answers `seq: 0` (an open gap, under Production gaps).
- **Commit point and numbering:** the tombstone batch carries the segment record (`tombstoned`),
  and `done` is written after it. Numbers are `max + 1`. Recovery deletes uncommitted objects, so
  each store needs its own sink root or prefix.
- **Verification before a tombstone** covers: digest and length of the read-back, each frame
  byte-identical to the hot frame, ids recomputed, and BIP-340 signatures (`VerifyMode::IdOnly`
  exists for stores that hold placeholder signatures).
- **The tombstone does not go through the writer thread.** A `folded_to_seq` guard narrows the
  race; a residual window remains (under Production gaps).
- **Read-through fetches whole segments** and caches the decoded records in an LRU (4 segments);
  frames are re-encoded on demand.
- **One archiver per store per process** (in-process lock), and runs are synchronous; the sink owns
  its own runtime for `object_store`.
- **The `parquet` feature is on by default**, so a plain build writes the record format.
  `--no-default-features` builds a JSONL-only crate without the Parquet dependencies.
- **Data pages hold 256 rows.** Measured on the bench segments: 1 024-row pages gave 225 B per
  event and a 0.54 ms pruned by-node read; 256-row pages give 244 B and 0.34 ms.
- **`SegmentFormat` gained** `writer_settings`, `check`, `verify_object` and `decode_node`, with
  defaults that do nothing (JSONL). `encode` now takes a `SegmentInfo` (segment id, seq range,
  count, policy hash), so a format can write it into its own metadata.
- **A by-node read of an uncached Parquet segment** decodes only that node's rows and caches the
  checked object (4 objects), not decoded records. A cold by-node read costs about 2.5 ms instead
  of 37 ms; a repeated one costs about 0.4 ms instead of the 0.1 ms of a cached decoded segment.
- **Parquet v1 refuses an event** whose `id`, `pubkey` or `sig` is not hex of the column's width,
  or that has no `type` or `project` tag, rather than writing a lossy column. Such a store archives
  as JSONL.
- **The Arrow schema is not embedded**, and the key-value metadata is exactly the six pinned keys.
  Readers ask for the segment schema themselves (`parquet_v1::schema()`, with `type`, `node` and
  `project` dictionary-typed).

## Production gaps

- **Object-store sink.**
  - `ObjectStoreSink` is tested only against the in-memory backend, not a real bucket. It has no
    retries, no multipart upload, and no conditional PUT.
  - A WORM or immutable bucket would refuse the reuse of an uncommitted segment number. Use
    content-addressed names or conditional writes there.
- **Range reads.** A cold read fetches the whole object and checks its sha256; that is most of the
  2.5 ms of a cold by-node read. Parquet's footer and page index would allow range GETs of the
  footer and the selected pages only. Integrity would then need page CRCs (the `parquet` crate's
  `crc` feature, not enabled) or per-row-group digests in the manifest.
- **Selective reads beyond `node`.** `get_event` and replays still decode whole segments. A read
  pruned by `seq` (whose page index is exact) would make a cold `get_event` as cheap as a by-node
  read.
- **Other Parquet readers.** The files are standard Parquet (v2 data pages, DELTA encodings,
  zstd), but only the `parquet` crate's own reader has read them here.
- **Vortex.** Not built. If it is added, it is a cache rebuilt from the Parquet segments.
- **GC of segments.** Segments are never deleted. There is no merging of small segments, no expiry
  of the archive itself, and no cleanup of index rows for deleted segments.
- **Legal hold.** There is no hold flag. A hold must block segment deletion (GC) and possibly
  archiving itself, for example with a per-node or per-label exclusion in the policy.
- **Store changes:**
  - ~~an archive-aware rebuild~~ — built: open with `StoreConfig::archive`;
  - the store's own `verify`/`check` stay hot-only: the archive-aware checks are this module's
    `verify_with_archive` and `check_node_state_with_archive` (see Checks);
  - the tombstone through the writer thread;
  - the `seq: 0` resend answer;
  - ~~`close_now` evidence~~ — built: open with `StoreConfig::archive`;
  - the port's prefix range.
- **Restore.** `ship::restore` rebuilds a full, unarchived store. Restoring an archived store means
  restore, then re-archive. A combined segments + archive restore is not built.
- **Operations.**
  - Nothing schedules `Archiver::run`. The service should call it off the writer thread, for
    example daily.
  - No metrics are exported.
  - A run plans in O(nodes + hot events); a closed-at index would make it O(closed in window).
  - `idem` keeps about 45 B per archived event until its window (30 days) ends.
- **fjall APIs.** `compact_hot` uses `rotate_memtable_and_wait` and `major_compact`, which are
  public but doc-hidden in fjall 3.1. Pin the fjall version, or ask upstream to stabilise them.
- **Encryption of segments at rest** (per-tenant keys) is not done.

## Tests

`cargo test -p sharedcontext --lib retention::` and `cargo test -p sharedcontext --test 'retention_*'` run the module's tests,
with the `parquet` feature (the default) or without it (`--no-default-features`). One of them, `crash_child`, is the child half of the abort
test and does nothing when run on its own. The archive, crash and replay tests run once per
compiled format (`compiled_formats()`); the primitives test involves no format.

- **unit:** policy defaults, hash and validation; watermark rules; node rules; reference
  coverage; JSONL round trip, frame-exact; manifest keys and ranges; both sinks.
- **unit, `parquet` v1:**
  - the round trip is frame-exact and gives the same frames as JSONL; data pages are v2; only the
    three dictionary columns have a dictionary page; every column has a page index;
  - a file written twice is byte-identical;
  - the manifest and settings check rejects each of these:
    - a manifest whose segment id, policy hash, first or last seq, count, format, version or
      writer settings differ;
    - files written outside the pinned set: the default `created_by`, writer version 1, no
      compression, chunk-only statistics, no sort order, dictionaries everywhere, two row groups,
      an extra key;
  - `encode` refuses what v1 cannot hold;
  - pruned and column-filter by-node reads agree with a full decode, and the page index prunes.
- **`tests/retention/archive.rs`:**
  - the round trip on both sinks: read-through equals the original records, `Include` gives the
    original log back at any page size, `Skip` is the hot store, archived ids are still taken,
    a reopen takes the fast path, appends continue after the archive;
  - by-node reads, cold and cached: Parquet reads only the node's rows and then reuses the cached
    object; JSONL loads the whole segment once;
  - the same log archived in each format gives identical frames;
  - JSONL and Parquet segments in one archive;
  - the eligibility rules;
  - one archiver per store;
  - concurrent reads and appends during a 32-segment run.
- **`tests/retention/primitives.rs`:** tombstone guards and lookups.
- **`tests/retention/crash.rs`:** injected failure and `abort()` between every step. Segment digests must
  match a clean run's, so this also shows each format writes reproducible bytes.
- **`tests/retention/replay.rs`:** 50K events, half archived, byte-for-byte replay, metrics.
