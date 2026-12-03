#!/usr/bin/env bash
# The s1 load run (1,000 agents, 60 min, claim_next) on a cloud VM with LOCAL NVMe, the store on
# that disk. Re-runs the laptop run of 2026-10-25 (628 appends > 1 s once the store passed ~1 GiB
# on a VM-backed laptop disk) on the hardware class a production deployment targets.
#
# Creates no cloud resources: run it on a VM you started, from a checkout of this repository.
# Writes everything under $OUT (see bench/README.md for the files and how to read them).
# Re-runnable; the store directory is removed at the end unless KEEP_STORE=1.
#
#   STORE_ROOT=/mnt/nvme crates/sharedcontext-scale/bench/run-s1-nvme.sh
#
# Variables: STORE_ROOT (required: a directory on the local NVMe), PRESET=s1, STRATEGY=claim_next,
# SAMPLE_S=10 (disk sampler), PROGRESS_S=10 (the harness's interval line), OUT=./out-nvme-<utc>,
# SKIP_BUILD=0, KEEP_STORE=0, ALLOW_NON_NVME=0 (refuse a network disk unless 1), FIO=1 (a 30 s fsync
# baseline when fio is installed), EXTRA_ARGS (more `scale` flags, e.g. "--seed 7").
set -euo pipefail

STORE_ROOT=${STORE_ROOT:?set STORE_ROOT to a directory on the local NVMe (e.g. /mnt/nvme)}
PRESET=${PRESET:-s1}
STRATEGY=${STRATEGY:-claim_next}
SAMPLE_S=${SAMPLE_S:-10}
PROGRESS_S=${PROGRESS_S:-10}
SKIP_BUILD=${SKIP_BUILD:-0}
KEEP_STORE=${KEEP_STORE:-0}
ALLOW_NON_NVME=${ALLOW_NON_NVME:-0}
FIO=${FIO:-1}
EXTRA_ARGS=${EXTRA_ARGS:-}
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
OUT=${OUT:-$PWD/out-nvme-$(date -u +%Y%m%dT%H%M%SZ)}
TARGET=${CARGO_TARGET_DIR:-$REPO/target}
RUN_DIR="$STORE_ROOT/wg-scale"
STORE="$RUN_DIR/$PRESET-$STRATEGY"

mkdir -p "$OUT"
LOG="$OUT/run.log"
: > "$LOG"
log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" | tee -a "$LOG"; }
die() { log "STOP: $*"; exit 3; }

[ "$(uname -s)" = Linux ] || die "Linux only (the sampler reads /proc and /sys)"
command -v python3 >/dev/null || die "python3 is needed for the summary"
mkdir -p "$RUN_DIR"

# ---- 1. the disk under STORE_ROOT must be local NVMe ------------------------------------------
SRC=$(findmnt -n -o SOURCE --target "$RUN_DIR")
FSTYPE=$(findmnt -n -o FSTYPE --target "$RUN_DIR")
OPTS=$(findmnt -n -o OPTIONS --target "$RUN_DIR")
DEV=$(basename "$(readlink -f "$SRC")")
PARENT=$(lsblk -n -o PKNAME "/dev/$DEV" 2>/dev/null | head -1)
DISK=${PARENT:-$DEV}
MODEL=$(cat "/sys/block/$DISK/device/model" 2>/dev/null | sed 's/ *$//' || true)
ROTA=$(cat "/sys/block/$DISK/queue/rotational" 2>/dev/null || echo "?")
SCHED=$(cat "/sys/block/$DISK/queue/scheduler" 2>/dev/null || echo "?")
INSTANCE=$(cat /sys/devices/virtual/dmi/id/product_name 2>/dev/null || echo "?")
log "host: $(nproc) CPUs, $(awk '/MemTotal/ {printf "%.1f GiB", $2/1048576}' /proc/meminfo), kernel $(uname -r), instance/product: $INSTANCE"
log "store disk: $SRC ($FSTYPE, $OPTS) on /dev/$DISK, model '$MODEL', rotational $ROTA, scheduler $SCHED"
case "$DISK" in nvme*) ;; *) [ "$ALLOW_NON_NVME" = 1 ] || die "/dev/$DISK is not an NVMe device (ALLOW_NON_NVME=1 to run anyway)";; esac
# network-attached volumes also appear as nvme on some clouds: refuse them by model name
if echo "$MODEL" | grep -qiE 'Elastic Block Store|PersistentDisk|Virtual Disk|Managed Disk'; then
  [ "$ALLOW_NON_NVME" = 1 ] || die "/dev/$DISK ('$MODEL') is a network volume, not local NVMe (ALLOW_NON_NVME=1 to run anyway)"
fi
FREE_GIB=$(df -BG --output=avail "$RUN_DIR" | tail -1 | tr -dc 0-9)
[ "${FREE_GIB:-0}" -ge 10 ] || die "need ≥ 10 GiB free under $RUN_DIR (s1 wrote 1.75 GiB; the journal preallocates)"
cat > "$OUT/env.json" <<EOF
{"preset":"$PRESET","strategy":"$STRATEGY","instance":"$INSTANCE","cpus":$(nproc),"mem_kib":$(awk '/MemTotal/ {print $2}' /proc/meminfo),"kernel":"$(uname -r)","disk":"$DISK","model":"$MODEL","fstype":"$FSTYPE","mount_options":"$OPTS","scheduler":"$SCHED","commit":"$(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo unknown)","started":"$(date -u +%Y-%m-%dT%H:%M:%SZ)"}
EOF

# ---- 2. optional fsync baseline (what one SyncAll batch costs on this disk) ---------------------
if [ "$FIO" = 1 ] && command -v fio >/dev/null; then
  log "fio: 30 s of 4 KiB sequential writes with fsync after each (the store's SyncAll shape)"
  fio --name=fsync-baseline --directory="$RUN_DIR" --rw=write --bs=4k --size=256m --fsync=1 \
      --time_based --runtime=30 --ioengine=sync --output-format=json > "$OUT/fio-fsync.json" 2>>"$LOG" || log "fio failed (continuing)"
  rm -f "$RUN_DIR"/fsync-baseline.*
else
  log "fio: skipped (FIO=$FIO, fio $(command -v fio >/dev/null && echo present || echo absent))"
fi

# ---- 3. build -----------------------------------------------------------------------------------
if [ "$SKIP_BUILD" != 1 ]; then
  log "build (release): scale, sharedcontext-store-check"
  (cd "$REPO" && CARGO_TARGET_DIR="$TARGET" cargo build --release -p sharedcontext-scale -p sharedcontext --bin scale --bin sharedcontext-store-check) >>"$LOG" 2>&1 || die "cargo build failed (see $LOG)"
fi
SCALE="$TARGET/release/scale"
CHECK="$TARGET/release/sharedcontext-store-check"
[ -x "$SCALE" ] && [ -x "$CHECK" ] || die "binaries not found under $TARGET/release"

# ---- 4. the run, with a disk sampler beside it ---------------------------------------------------
rm -rf "$STORE"
DISKSTAT_DEV=$DEV
sample() { # every SAMPLE_S: store size, journals, tables per keyspace, device counters, harness RSS
  local pid=$1 t0 now
  t0=$(date +%s)
  printf 't_s\tstore_bytes\tjournal_files\tjournal_bytes\ttables\ttable_bytes\tlargest_keyspace_tables\tsectors_written\twrite_ios\tio_ms\tweighted_io_ms\tin_flight\trss_kib\n' > "$OUT/samples.tsv"
  while kill -0 "$pid" 2>/dev/null; do
    now=$(date +%s)
    local store_b=0 jn=0 jb=0 tn=0 tb=0 tmax=0 rss=0
    if [ -d "$STORE" ]; then
      store_b=$(du -sb "$STORE" 2>/dev/null | cut -f1 || echo 0)
      read -r jn jb < <(find "$STORE" -maxdepth 1 -name '*.jnl' -printf '%s\n' 2>/dev/null | awk '{n++; b+=$1} END {print n+0, b+0}')
      read -r tn tb tmax < <(for d in "$STORE"/keyspaces/*/tables; do [ -d "$d" ] && find "$d" -type f -printf '%s\n' | awk '{n++; b+=$1} END {print n+0, b+0}'; done 2>/dev/null | awk '{n+=$1; b+=$2; if ($1>m) m=$1} END {print n+0, b+0, m+0}')
    fi
    # /proc/diskstats: field 10 sectors written, 8 writes completed, 13 io ms, 14 weighted io ms, 12 in flight
    read -r ws wio iot wiot inf < <(awk -v d="$DISKSTAT_DEV" '$3==d {print $10, $8, $13, $14, $12}' /proc/diskstats)
    rss=$(awk '/VmRSS/ {print $2}' "/proc/$pid/status" 2>/dev/null || echo 0)
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$((now - t0))" "$store_b" "$jn" "$jb" "$tn" "$tb" "$tmax" "${ws:-0}" "${wio:-0}" "${iot:-0}" "${wiot:-0}" "${inf:-0}" "${rss:-0}" >> "$OUT/samples.tsv"
    sleep "$SAMPLE_S"
  done
}

log "start scale --preset $PRESET --strategy $STRATEGY --dir $RUN_DIR (progress every ${PROGRESS_S}s, disk samples every ${SAMPLE_S}s)"
# shellcheck disable=SC2086
"$SCALE" --preset "$PRESET" --strategy "$STRATEGY" --dir "$RUN_DIR" --keep-store --progress-s "$PROGRESS_S" $EXTRA_ARGS \
  > "$OUT/scale.jsonl" 2> "$OUT/scale.err" &
PID=$!
sample "$PID" &
SAMPLER=$!
RC=0
wait "$PID" || RC=$?
wait "$SAMPLER" 2>/dev/null || true
log "scale exited $RC"

# ---- 5. the store's own check on the kept store --------------------------------------------------
ACKED=$(sed -n 's/.*"max_acked_seq":\([0-9][0-9]*\).*/\1/p' "$OUT/scale.jsonl" | tail -1)
if [ -n "$ACKED" ] && [ -d "$STORE" ]; then
  CRC=0
  "$CHECK" "$STORE" "$ACKED" > "$OUT/store-check.json" 2>&1 || CRC=$?
  log "sharedcontext-store-check: exit $CRC $(head -c 400 "$OUT/store-check.json")"
else
  log "no max_acked_seq in scale.jsonl or no store: store check skipped"
fi
du -sb "$STORE" 2>/dev/null | cut -f1 > "$OUT/store-final-bytes" || true
[ "$KEEP_STORE" = 1 ] || rm -rf "$STORE"

# ---- 6. summary: pass bar, tail, and the time series ---------------------------------------------
python3 - "$OUT" <<'PY'
import json, re, sys, os
out = sys.argv[1]
rep = None
for line in open(os.path.join(out, "scale.jsonl")):
    line = line.strip()
    if line.startswith("{"):
        rep = json.loads(line)
series = []
pat = re.compile(r"(\w+)=([0-9.]+)")
for line in open(os.path.join(out, "scale.err")):
    if "win_append_p99_ms=" not in line:
        continue
    m = re.search(r"t=([0-9]+)s", line)
    row = {"t_s": int(m.group(1))} if m else {}
    row.update({k: float(v) for k, v in pat.findall(line) if k != "t"})
    series.append(row)
cols = ["t_s", "head", "ev/s", "win_appends", "win_append_p99_ms", "win_append_max_ms", "win_append_over_1s", "win_claim_p99_ms", "win_claim_max_ms", "journals", "journal_mib", "flushes_pending", "compactions_active", "compactions_done", "compacting_s", "write_buffer_mib", "rss"]
with open(os.path.join(out, "progress.tsv"), "w") as f:
    f.write("\t".join(cols) + "\n")
    for r in series:
        f.write("\t".join(str(r.get(c.replace("ev/s", "s"), r.get(c, ""))) for c in cols) + "\n")
summary = {"intervals": len(series)}
if rep:
    cl, ap = rep.get("claim_latency_us", {}), rep.get("append_latency_us", {})
    summary.update({
        "integrity_ok": rep.get("integrity_ok"), "pass_bar": rep.get("pass_bar"),
        "events": rep.get("events"), "claims_ok": rep.get("claims", {}).get("ok"),
        "claim_p99_ms": cl.get("p99", 0) / 1000, "claim_max_ms": cl.get("max", 0) / 1000, "claim_over_1s": cl.get("over_1s"),
        "append_p99_ms": ap.get("p99", 0) / 1000, "append_max_ms": ap.get("max", 0) / 1000, "append_over_1s": ap.get("over_1s"),
        "double_claims": rep.get("claim_violations"), "acked_missing": rep.get("check", {}).get("acked_missing"),
        "reopen_ms": rep.get("check", {}).get("reopen_ms"), "store_disk_bytes": rep.get("store_disk_bytes"),
    })
stalls = [r for r in series if r.get("win_append_over_1s", 0) > 0]
summary["intervals_with_appends_over_1s"] = [{"t_s": r.get("t_s"), "over_1s": int(r["win_append_over_1s"]), "max_ms": r.get("win_append_max_ms"), "journals": r.get("journals"), "journal_mib": r.get("journal_mib"), "compactions_active": r.get("compactions_active"), "flushes_pending": r.get("flushes_pending")} for r in stalls]
if series:
    summary["journal_mib_max"] = max(r.get("journal_mib", 0) for r in series)
    summary["compactions_done"] = series[-1].get("compactions_done")
    summary["compacting_s"] = series[-1].get("compacting_s")
json.dump(summary, open(os.path.join(out, "summary.json"), "w"), indent=2)
print(json.dumps(summary, indent=2))
PY
log "summary in $OUT/summary.json; time series in $OUT/progress.tsv (harness) and $OUT/samples.tsv (disk)"
log "done"
exit "$RC"
