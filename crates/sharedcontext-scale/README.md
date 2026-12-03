# sharedcontext-scale — the load harness

The question: *agents work tickets 1000× more than humans — are we prepared for scale and speed?*
The bar: an atomic `claim_next` that hands each agent a different item, and **a 1,000-agent
one-hour test**. This crate is that test: `scale` runs N
simulated agents, one producer, one steward and the system key against **one in-process
`FjallStore`** (the one-service-per-tenant model: one writer thread, `SyncAll` group commit, the log
validating against fjall-backed state), and reports one JSON line per run.

## What runs

| actor | key | does |
|---|---|---|
| N agents (default 1,000) | `agent-00000…`, role `agent`, deterministic keys from `--seed`, 600 events/min, 3 open claims (the default registry limits) | find work → claim → renew every `lease_s / 3` while working (think time from a distribution) → 1–3 working notes → success: the evaluator's run closes the node · failure (5 %): `claim.released{abandoned}` · crash (2 %): stops renewing and never releases, comes back after `restart_ms` → again. Idle agents poll every `poll_ms` ± 50 % |
| producer | `producer-a`, role `agent` | an optional burst at t = 0, then `rate` nodes/s (open loop: arrivals do not slow down when the store does). Each node: `node.created` (issue; severity 5 % critical / 20 % high / 50 % medium / 25 % low; 1–3 covers; a ~300-byte body), plus a `blocks` link from a recent open node on 10 % and a `serves` link to a goal on 10 %, in one `append_batch` |
| steward | `steward-a` | `project.created` and 5 goals (owner = steward, weights 10–90) |
| system | `system-a` (the store's `system_signer`) | the evaluator: `findings.seen` (all covers gone) + `evidence.attached` (Build, full, exact) in one batch when an agent finishes; the store's close reaction appends `node.closed{done, evidence}` in the same batch. The sweeper: `FjallStore::sweep` every `sweep_ms` (`claim.expired` for every lapsed lease) |

Agents are tokio tasks on a multi-thread runtime; every store call runs on the blocking pool (the
store API is synchronous and single-writer: concurrent calls meet in the writer's group commit, as
MCP requests would in a service). Signatures are real BIP-340 and the store verifies them
(`Verification::Strict`) unless `--no-crypto`.

**Finding work.** The store has no claimable index (`next()` exists only on the in-memory log), so
the harness keeps the read model a store-backed MCP `next()` would need, through the public API: a
tailer follows `events(after_seq)`, re-reads each node an event can make (un)claimable with
`read(node)` (`claimable` = ready ∧ no live claim ∧ no open blocker ∧ not a goal) and ranks it with
`rank_key(node)` (`next()` order: severity → goal weight → transitive unblock count → age → id).
Entries are versioned by `folded_to_seq`, so an older view never overwrites a newer one. Both
strategies read the same index.

### The two claim strategies (`ClaimStrategy`)

- **naive** — what an agent does with today's API: take the best node from the ready list, append
  `claim.taken`, on a node conflict (`already_claimed`, `not_claimable`, …) try the next untried
  one (≤ 10 per poll). Its race window is the read model's lag plus the group-commit latency; over a
  network add the client round trip, so the contention measured here is a lower bound.
- **claim_next** — the store's shape (claims stay signed by the claimant): (1) atomically **reserve**
  the best ready node that no live reservation holds (operational, no event, TTL 5 s; never one node
  to two concurrent callers), (2) the agent signs `claim.taken` for it and appends it; within the TTL
  the reservation turns into the claim, after it, it lapses. **Default: the store's `claim_next`**
  (`FjallStore::claim_next`: pick, the agent's own signature and the append inside one writer
  step — `StoreClaimer`). `--claim-next-impl emulated` selects `Reserver`, the in-crate
  reservation table written before the store had it (one lock covers pick, reserve and the
  turn-into-claim), kept for comparison; the cloud numbers below were measured with it. 0.5 % of
  reservations are dropped on purpose (a client lost between the two steps) so the lapse path runs
  (the store: `reserve_next` then abandon). Harness-side reservation counts (`made`, `converted`, …) are
  only filled by the emulation; the store reports none yet.

## What is measured

All latencies are HDR histograms (`p50 p90 p99 p999 max`, plus counts over 50 ms / 250 ms / 1 s).

| field | meaning |
|---|---|
| `claim_latency_us` | request → claim acked, successful claims, including the ready read, the reservation and every retry |
| `claims` | `ok`, `attempts`, `conflicts` (node-reason rejects), `conflicts_per_claim`, `gave_up` (polls that saw work and ended without a claim), `empty_polls`, `per_s` |
| `reservations` | claim_next: `made`, `converted` (claim acked within the TTL), `rejected`, `lapsed`, `lapsed_then_claimed`, `dropped`, `open_at_end`, `lapse_rate`, `lapse_rate_excl_dropped` |
| `ttfc_ms` | time to first claim for new work, from the log: `node.created` receipt → first `claim.taken` receipt (nodes created unblocked) |
| `append_latency_us` | every append / `append_batch` call, request → ack, rejects included |
| `sweeper_lag_ms` | from the log: `lease_until` → `claim.expired` receipt |
| `index_lag_ms` | the read model's staleness: receipt → applied to the ready index |
| `events` | `run` (events appended), `per_s_mean`, slowest and fastest ~10 s window |
| `rejects`, `rejects_journal` | rejects by `what:reason`, and the store's reject-journal counter |
| `double_claims_log`, `double_claims_client`, `claim_violations` | **One node never held by two agents.** Log: a `claim.taken` while the log's own live claim on that node had not ended (released / expired / closed). Client: a claim acked to one agent while another agent's lease — by a conservative bound from its last send time, rounded down to the second — was still live. Must be 0 |
| `work` | nodes created, tasks closed / failed, crashes, renewals, claims lost, notes, closes and claims seen in the log, expiries, `close_missing` (an evidence run that did not close) |
| `peak_rss_mib` | VmHWM of the process (store **and** harness: agents, index, acked list, blocking threads), reset per run (`peak_rss_reset`) |
| `store_bytes`, `store_disk_bytes` | apparent and allocated size of the store directory (fjall preallocates its journal) |
| `node_cache`, `goal_entry_bytes_max` | the writer's `node_state` LRU (entries, bytes, hit rate); the largest goal entry (its `served_by` grows with every serving node) |
| `check` | after the run: close, **reopen** (`reopen_ms`, `reopen_events_read` — 0 = O(meta)), the integrity walk (`verify`) and the full derived-state re-fold (`check_node_state`) — the logic of the store's `check` bin through its API — and every acked event (seq + first 64 bits of its id) found at its seq: `acked`, `acked_missing` |
| `integrity_ok` | check clean ∧ no acked loss ∧ no double claim ∧ no store failure; drives the exit code |
| `pass_bar` | see below |

## Scenarios

`scale --preset P [--strategy naive|claim_next|both] [--dir DIR] [--seed N] [overrides]`
(`scale --help` lists every override; default strategy `both`, claim_next first).

| preset | agents | length | producer | lease | think (ms) | notes |
|---|---|---|---|---|---|---|
| `smoke` | 50 | 20 s | 10 nodes/s | 6 s | exp:2000 | cloud check, < 1 min per strategy on 2 vCPU |
| `s1` | 1,000 | **60 min** | 50 nodes/s | 30 s | exp:10000 | the one-hour test the pass bar is for |
| `s1short` | 1,000 | 10 min | 50 nodes/s | 30 s | exp:10000 | quick check of s1 |
| `s2` | 1,000 | until drained (cap 600 s) | burst of 5,000 at t = 0 | 30 s | exp:5000 | drain time in `drained_s` |
| `s3` | 10,000 | 3 min | 50 nodes/s | 30 s | exp:10000 | idle-polling and contention pressure |

Time is compressed: lease 30 s and sweep 1 s keep the production ratio (30 min lease, 60 s sweep).

## How to run

**Cloud / any Linux box** (release build of this crate only):

```
export CARGO_TARGET_DIR=…            # as usual
cargo build --release -p sharedcontext-scale --bin scale
$CARGO_TARGET_DIR/release/scale --preset smoke --dir /tmp/wg-scale > smoke.jsonl
```

**Cloud VM with local NVMe** (the re-run of s1 before general availability) — `bench/run-s1-nvme.sh`
and its runbook `bench/README.md`: checks the store is on local NVMe, runs s1 with the store there,
samples the disk beside it, and summarises tail latency next to fjall's journal and compaction
state. Every progress line (`--progress-s`) also carries that interval's append p99 / max / count
over 1 s, claim p99 / max, and fjall's `journals`, `journal_mib`, `flushes_pending`,
`compactions_active`, `compactions_done`, `compacting_s` and `write_buffer_mib`.

**Mac (Colima Linux VM through Docker)** — `mac/`:

1. From the repository root: `git archive --format=tar.gz -o crates/sharedcontext-scale/mac/sharedcontext-src.tar.gz HEAD`
2. `crates/sharedcontext-scale/mac/run-scale.sh` (bash; variables `CPUS=8 MEMORY=16g RUN_S1_NAIVE=1
   SKIP_BUILD=0 IMAGE=… VOLUME=…`). It builds `Dockerfile.scale` (rust:1-bookworm, `--release`:
   `scale`, `sharedcontext-store-check`, `sharedcontext-store-latency`; runtime on bookworm-slim), then runs
   smoke → s2 → s1short (both strategies) → s1 claim_next → s1 naive (skip with `RUN_S1_NAIVE=0`)
   → s3 (both), each in its own container with `--cpus/--memory` (no swap) and `--network none`,
   the store on the named volume. After each run the kept store is checked again with the store's
   own `sharedcontext-store-check` (`out/<name>.check.json`) and removed. Outputs:
   `out/scale-<preset>-<strategy>.jsonl` + `.err`, `run-scale.log`, `out/run-scale.done`.
   Expected wall time ≈ 2.5 h including the image build (s1 naive is 60 min of it).

## Results (a VM with 2 vCPU and 7 GiB, shared with other builds; release build)

Final code, `scale` defaults per preset (real signatures, `Strict`, 0.5 % reservation drops).
Every run: `check` clean after reopen (O(meta): 0 events read), **0 acked events missing, 0 double
claims** (log and client), 0 appends over 1 s. Raw lines: the JSON each run printed.

| run | strategy | events/s | claims | conflicts per claim | claim p50 / p99 / max (ms) | append p99 / max (ms) | first claim p50 / p99 (ms) | sweeper lag p99 | peak RSS | store on disk | reopen |
|---|---|---|---|---|---|---|---|---|---|---|---|
| smoke (50 agents, 20 s) | claim_next | 74 | 207 | 0 | 0.78 / 6.1 / 22 | 12.9 / 40 | 13 / 72 | 0.92 s | 16 MiB | 3.6 MiB | 25 ms |
| smoke | naive | 74 | 213 | 0.11 | 0.93 / 2.4 / 12 | 4.3 / 39 | 15 / 88 | 0.15 s | 26 MiB | 3.7 MiB | 28 ms |
| 1,000 agents × 120 s, 50 nodes/s (s1 shape) | claim_next | 377 | 6,394 | **0** | 0.97 / **5.3** / 183 | 21 / 450 | 4 / 22 | 0.83 s | 151 MiB | 65 MiB | 273 ms |
| same | naive | 377 | 6,345 | **2.5** (16,002 rejects, 9,264 polls gave up) | 0.97 / **32** / 468 | 47 / 273 | 4 / 25 | 0.42 s | 187 MiB | 94 MiB | 526 ms |
| s2 (5,000 at once, 1,000 agents) | claim_next | 508 | 5,411 | **0** — drained in **76 s** | 1.3 / **35** / 49 | 37 / 350 | 8,351 / 21,823 | 0.44 s | 136 MiB | 52 MiB | 52 ms |
| s2 | naive | 385 | 5,355 | **10.8** (57,787 rejects) — drained in 99 s | 2.2 / **181** / 1,149 | 145 / 388 | 14,127 / 27,855 | 0.88 s | 316 MiB | 156 MiB | 468 ms |

Also: claim_next, 1,000 agents × **240 s**: 93,654 events (390/s), 12,774 claims, 0 conflicts,
claim p99 7.7 ms (max 376 ms), append max 439 ms, 225 leases expired and swept (lag p99 0.87 s),
peak RSS **flat at 161–163 MiB from t = 140 s**, 140 MiB on disk, reopen 442 ms, check clean,
93,660 acked / 0 missing. Reservation lapses beyond the deliberate drops: 0 in every run.

**Reading.**

- At the s1 load shape (1,000 agents, 50 new nodes/s ≈ 380 events/s), the store with claim_next
  hands out claims with **p99 5–8 ms on 2 shared vCPUs**, no conflict, flat memory, reopen < 0.5 s.
  The pass bar holds here with a wide margin; the one-hour run on a dedicated machine is what
  decides it.
- **Naive claiming does not scale with agents.** Already at steady load, 2.5 conflicts per claim;
  in a burst, 10.8 per claim, claim p99 ×5, append p50 ×8 (10.8 vs 1.4 ms: the single writer is busy
  committing rejects — each conflict is a journaled reject and an fsync), 3× the disk,
  2.3× the memory, and a 30 % slower drain. That is the case for `claim_next`.
- s2's long time-to-first-claim is the queue: 5,000 items for 1,000 agents with 5 s think time, plus
  crashed claims waiting out their 30 s lease before the sweeper frees them.
- No multi-second stall at these rates on this VM (max append 450 ms). Earlier container stalls came
  at saturation on a laptop's virtual disk; s3 and the hour run will show whether they return under
  sustained agent load.
- This VM is shared with other builds; expect ± 15–20 % between runs. Agents, their
  signing and the store share the same CPUs, so these numbers are conservative for the store.

## Pass bar

At **s1 (1,000 agents, 60 min) with claim_next**, on the target hardware (Mac VM, 8 CPU / 16 GiB):

1. claim latency **p99 < 50 ms**;
2. **zero acked loss** (`check.acked_missing == 0`, `sharedcontext-store-check` exit 0);
3. **`check` clean** after reopen (integrity walk + full derived-state re-fold);
4. **zero double claims** (`claim_violations == 0`) — the bar's "a different item for each agent".

Reported, not gating (watch for drift between runs): `lapse_rate_excl_dropped` ≈ 0; append max
< 1 s (the earlier container runs stalled 6–10 s); `sweeper_lag_ms` p99 ≤ `sweep_ms` + 1 s;
`reopen_ms` < 1 s; `peak_rss_mib` flat over the hour. **naive** at the same load is expected to
show the contention (conflicts per claim > 1, a reject-journal write per conflict) — that is the
argument for `claim_next`, not a failure.

## Design choices

| # | Choice |
|---|---|
| 1 | Load model: open-loop producer (fixed arrival rate, catches up after a stall); closed-loop agents that poll every `poll_ms` ± 50 % when idle; agents start spread over `stagger_ms` |
| 2 | Compressed time: lease 30 s, sweep 1 s, think exp mean 10 s (s1); lease/sweep ratio kept at the production 30× |
| 3 | The read model is harness-side (tailer over `events` + `read` + `rank_key`), shared by both strategies, versioned by `folded_to_seq`; the store has no claimable index |
| 4 | naive = take the best of `next()` (top-1, `--naive-spread` to randomise), ≤ 10 attempts per poll against untried nodes; agent-reason rejects (rate limit, open-claims cap) end the poll |
| 5 | claim_next emulation = reservation table under the ready index's lock (TTL 5 s, as the store's), then the claimant's own signed claim through the normal append path; settling a reservation and marking the node claimed happen in the same critical section; 0.5 % of reservations dropped on purpose to measure lapses |
| 6 | Evidence close: the system key plays the evaluator and appends `findings.seen` + `evidence.attached` in one batch when the agent finishes; a successful agent does not release (the close ends the claim) |
| 7 | Failure = `claim.released{abandoned}`; crash = stop renewing at a random point of the work, back after `restart_ms` (default = lease); a refused renewal drops the work |
| 8 | Registry: production limits for agents (600 events/min, 3 open claims); producer as role `agent` with a 10 M/min bucket; fold params left at the policy default. The registry is part of the policy document every frame's policy version hashes, so the store's `check` bin validates a kept store under the run's own policy, which the store records at creation (see `docs/store/store.md`; before that it folded under the test policy and failed every frame). `--print-policy` writes the run's policy for a store kept earlier |
| 9 | Real BIP-340 signing and `Strict` verification by default, all in one process: the agents' signing CPU lands on the store's box (conservative) |
| 10 | Two independent double-claim checks (log-derived and client-side with a conservative lease bound); both must be 0 |
| 11 | Acked-loss check: every acked event's (seq, 64-bit id prefix) present after reopen, plus the store's `check` bin on the kept store in the container script |
| 12 | Peak RSS is the whole process (store + harness), reset per run with `clear_refs`; one container per run |
| 13 | s2 ends when the burst is drained (closes ≥ burst), cap 600 s |
| 14 | Shape: blocks from one of the last 64 created nodes still open (10 %), serves one of 5 goals (10 %), severity mix 5/20/50/25, 1–3 covers derived from the node id |
| 15 | Pass bar as above (claim p99 < 50 ms, zero acked loss, check clean, zero double claims at s1 with claim_next) |

## Not modelled

The MCP/network hop (agents are in-process: no client round trip, no request parsing), several
tenants per machine, the segment shipper and the retention tier running during the load, adapters,
power loss under load (done separately on LazyFS), and humans.
