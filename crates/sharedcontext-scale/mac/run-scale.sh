#!/usr/bin/env bash
# Load test for the sharedcontext store, on a Mac through Docker (Colima Linux VM).
# Builds the image from sharedcontext-src.tar.gz (next to this script), then runs, in order:
#   smoke (both strategies) -> s2 (both) -> s1short (both) -> s1 claim_next -> s1 naive -> s3 (both)
# Each run is its own container with CPU and memory limits; the store lives on a named volume, is
# kept after the run, checked again with the store's own check bin, then removed.
# Writes next to this script: out/scale-<preset>-<strategy>.jsonl (+ .err, + .check.json),
# run-scale.log, and touches out/run-scale.done at the end. Re-runnable: outputs are overwritten.
# No network use except the crates download during `docker build`; no sudo.
set -euo pipefail

CPUS=${CPUS:-8}
MEMORY=${MEMORY:-16g}
IMAGE=${IMAGE:-sharedcontext-scale:local}
VOLUME=${VOLUME:-sharedcontext-scale-data}
RUN_S1_NAIVE=${RUN_S1_NAIVE:-1}
SKIP_BUILD=${SKIP_BUILD:-0}

cd "$(dirname "$0")"
OUT=out
LOG=run-scale.log
mkdir -p "$OUT"
rm -f "$OUT/run-scale.done"
: > "$LOG"

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" | tee -a "$LOG"; }

command -v docker >/dev/null || { log "STOP: docker not found"; exit 3; }
[ -f sharedcontext-src.tar.gz ] || { log "STOP: sharedcontext-src.tar.gz not found next to this script"; exit 3; }
log "docker: $(docker info --format '{{.OperatingSystem}}, {{.NCPU}} CPUs, {{.MemTotal}} bytes, {{.Architecture}}' 2>/dev/null || echo unknown)"
log "limits per run: --cpus $CPUS --memory $MEMORY (no swap); volume $VOLUME; RUN_S1_NAIVE=$RUN_S1_NAIVE"

if [ "$SKIP_BUILD" != "1" ]; then
  log "build $IMAGE"
  docker build -f Dockerfile.scale -t "$IMAGE" . >>"$LOG" 2>&1 || { log "STOP: docker build failed (see $LOG)"; exit 3; }
fi
docker volume create "$VOLUME" >/dev/null

run_one() { # $1 = preset, $2 = strategy
  local preset=$1 strategy=$2
  local name="scale-$preset-$strategy"
  local store="/data/$preset-$strategy"
  local rc=0 acked
  log "start $name"
  docker run --rm --network none --cpus "$CPUS" --memory "$MEMORY" --memory-swap "$MEMORY" \
    -v "$VOLUME:/data" "$IMAGE" \
    scale --preset "$preset" --strategy "$strategy" --dir /data --keep-store \
    >"$OUT/$name.jsonl" 2>"$OUT/$name.err" || rc=$?
  log "end $name: exit $rc"
  acked=$(sed -n 's/.*"max_acked_seq":\([0-9][0-9]*\).*/\1/p' "$OUT/$name.jsonl" | tail -1)
  if [ -n "$acked" ]; then
    rc=0
    docker run --rm --network none -v "$VOLUME:/data" "$IMAGE" \
      sharedcontext-store-check "$store" "$acked" >"$OUT/$name.check.json" 2>&1 || rc=$?
    log "store check $name: exit $rc $(cat "$OUT/$name.check.json")"
  fi
  docker run --rm --network none -v "$VOLUME:/data" "$IMAGE" rm -rf "$store" || log "could not remove $store from $VOLUME"
}

run_one smoke claim_next
run_one smoke naive
run_one s2 claim_next
run_one s2 naive
run_one s1short claim_next
run_one s1short naive
run_one s1 claim_next
if [ "$RUN_S1_NAIVE" = "1" ]; then
  run_one s1 naive
else
  log "skip s1 naive (RUN_S1_NAIVE=$RUN_S1_NAIVE)"
fi
run_one s3 claim_next
run_one s3 naive

log "--- summary (integrity_ok and pass_bar per run)"
for f in "$OUT"/scale-*.jsonl; do
  log "$(basename "$f" .jsonl): $(grep -o '"integrity_ok":[a-z]*' "$f" | tail -1) $(grep -o '"pass_bar":{[^}]*}' "$f" | tail -1)"
done
touch "$OUT/run-scale.done"
log "done"
