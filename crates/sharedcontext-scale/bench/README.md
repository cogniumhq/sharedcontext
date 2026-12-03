# s1 on cloud NVMe — runbook (prepared, not yet run)

**Why.** The one-hour 1,000-agent run passed on a laptop (2026-10-25), but 628 of about 1.45 M
appends (0.04 %) took more than 1 s once the store passed about 1 GiB. That host's disk sits under a
VM; the earlier diagnosis put saturation stalls there. A production deployment needs the same run on
the hardware class it targets: a cloud VM with **local NVMe**, the store on that disk, watching compaction and journal
size over the hour.

**What it runs.** `run-s1-nvme.sh` builds `scale` and `sharedcontext-store-check` (release), checks that
the store directory is on local NVMe, optionally takes a 30 s `fio` fsync baseline, then runs the
`s1` preset (1,000 agents, 60 min, `claim_next`, real signatures, `Strict`) with the store on the
NVMe, samples the disk beside it, runs the store's own check on the kept store, and writes a
summary. It creates no cloud resources.

## 1. The VM (yours to create)

- A storage-optimised instance with **instance-store / local SSD NVMe** (AWS `i4i`, `c6id`, `m6id`
  families; GCP `n2-standard-*` with local SSD; Azure `Lsv3`). Not a network volume (EBS,
  Persistent Disk, Managed Disk): the script refuses those by device model unless
  `ALLOW_NON_NVME=1`.
- 8 vCPU / 16 GiB or more, to match the laptop run's container (`--cpus 8 --memory 16g`); note the
  shape in the record.
- Linux with `git`, a Rust toolchain (`rustup`, stable), `python3`; `fio` optional.
- The same host can then run the power-loss test.

## 2. Prepare the disk (once per VM; destroys what is on the device)

```
lsblk -o NAME,MODEL,SIZE,MOUNTPOINT             # find the instance-store NVMe, e.g. nvme1n1
sudo mkfs.ext4 -F /dev/nvme1n1                  # or xfs; record which
sudo mkdir -p /mnt/nvme && sudo mount -o noatime /dev/nvme1n1 /mnt/nvme
sudo chown "$USER" /mnt/nvme
```

## 3. Run

```
git clone <this repository> sharedcontext && cd sharedcontext && git checkout <commit to test>
STORE_ROOT=/mnt/nvme crates/sharedcontext-scale/bench/run-s1-nvme.sh
```

About 65–75 min (build ≈ 5 min on 8 vCPU, the hour, the check). Run it under `tmux` or `nohup`.
Variables: `PRESET` (`s1short` for a 10-minute rehearsal first), `STRATEGY` (default
`claim_next`), `SAMPLE_S` / `PROGRESS_S` (10 s), `OUT`, `KEEP_STORE=1` (keep the store for a
second look), `SKIP_BUILD=1`, `FIO=0`, `EXTRA_ARGS`.

## 4. What it writes (`$OUT`, default `./out-nvme-<utc>/`)

| file | content |
|---|---|
| `env.json` | instance, CPUs, memory, kernel, disk model, file system and mount options, scheduler, commit |
| `fio-fsync.json` | 4 KiB writes with an fsync each, 30 s: the floor of one `SyncAll` batch on this disk |
| `scale.jsonl` | the harness's report line (pass bar, claim and append histograms incl. `over_1s`, double claims, acked loss, reopen) |
| `scale.err` | one line every `PROGRESS_S`: throughput, **that interval's** append p99 / max / count over 1 s and claim p99 / max, and fjall's state — `journals`, `journal_mib`, `flushes_pending`, `compactions_active`, `compactions_done`, `compacting_s`, `write_buffer_mib` |
| `progress.tsv` | the same lines as a table (one row per interval) |
| `samples.tsv` | every `SAMPLE_S` from outside the process: store bytes, journal files and bytes, table files and bytes (all keyspaces; the largest keyspace's table count), the device's sectors written, write I/Os, I/O ms, weighted I/O ms, in-flight, harness RSS |
| `store-check.json` | `sharedcontext-store-check` on the kept store against the last acked seq |
| `summary.json` | the pass-bar fields, claim and append p99 / max / over-1-s, double claims, acked missing, reopen, peak journal size, compactions, and every interval that had an append over 1 s with the journal and compaction state at that time |

## 5. Reading it

- **Pass bar** (as in `../README.md`): claim p99 < 50 ms, zero acked loss, check clean, zero double
  claims — `summary.json` `pass_bar`, `acked_missing`, `double_claims`, and the store check's exit
  code.
- **The follow-up question**: is `append_over_1s` 0 on NVMe? If not, look at
  `intervals_with_appends_over_1s`: stalls that line up with `flushes_pending > 0` or a jump in
  `compactions_done` / `compacting_s` point at flush or compaction back-pressure in fjall (write
  stall); stalls with a high `weighted_io_ms` delta and `in_flight` in `samples.tsv` and no fjall
  activity point at the device. Compare `journal_mib` with the 64 MiB journal cap
  (`StoreConfig::max_journaling_bytes`): a journal held at the cap while flushes are pending is the
  known restart-cost/throughput trade-off of the sizing defaults.
- Record the result with its date, `env.json` and `summary.json` copied in, and keep the raw
  directory.
