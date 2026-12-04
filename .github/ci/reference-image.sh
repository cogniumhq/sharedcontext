#!/bin/sh
# Build the reference image (Dockerfile at the repository root) for the Docker server's own
# platform, never pushed, and smoke-run it as a server runs it. Run by the `image` job of
# .github/workflows/ci.yml and by .github/workflows/release.yml before it publishes; runnable with
# any Docker client:
#
#   sh .github/ci/reference-image.sh      # from the repository root
#   SC_CI_TAG=<name>                      # optional; names the image, containers and volume
#   SC_CI_KEEP_IMAGE=1                    # optional; keep the image (sharedcontext-ci:<tag>)
#
# Checks:
# - the image: runs as 10001:10001, its labels, default command and port, no shell, its size;
#   `sharedcontext-store-check` and `ticket-mcp` are runnable, and the steward's tool is absent;
# - the build is the core's own (core plus GitHub sync, with `s3`): load probes show a `gateway`
#   section refused as read by no part (PartNotInBuild), a tracker section other than `github`
#   refused (TrackerNotInBuild), and an `s3` ship target loading (not ShipS3NotBuilt);
# - a run under `profile: production` (read-only root file system, a small /tmp, the store on a
#   volume, secrets passed by name): `--init-policy` writes the policy, /healthz and /readyz
#   answer, /mcp refuses a request without a bearer and answers `tools/list` with one, /metrics
#   answers, SIGTERM ends it with exit 0, and the image's store check passes on the store;
# - the generic HTTP directory client (`directory.kind: "http"`, feature `directory-http`): a
#   config whose directory answers nothing (a loopback port with no listener) loads and the
#   service starts; /readyz stays ready (a directory outage never stops the work log) and reports
#   the failed read under `degraded.directory.error`.
#
# No host port, no bind mount (the configs go into the volume with `docker cp`), no credential from
# outside, and no value is printed: the system key and the bearer are random per run and reach the
# containers by name (`-e NAME`). Everything it creates is removed on exit.
set -eu

tag=${SC_CI_TAG:-local-$(date +%s)-$$}
IMAGE="sharedcontext-ci:$tag"
RUN="sharedcontext-ci-$tag"
VOL="$RUN-data"
# The probes' HTTP client, run in the service container's network namespace, so nothing is
# published on the host.
BUSYBOX=docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec

tmp=$(mktemp -d)
cleanup() {
  docker rm -f "$RUN" "$RUN-seed" "$RUN-dir" > /dev/null 2>&1 || true
  docker volume rm "$VOL" > /dev/null 2>&1 || true
  [ -n "${SC_CI_KEEP_IMAGE:-}" ] || docker image rm "$IMAGE" > /dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
fail() {
  echo "reference image check failed: $*" >&2
  docker logs "$RUN" 2>&1 | tail -60 >&2 || true
  exit 1
}
hex32() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
sha256() { if command -v sha256sum > /dev/null 2>&1; then sha256sum | cut -d' ' -f1; else shasum -a 256 | cut -d' ' -f1; fi; }
probe() { docker run --rm --network "container:$RUN" "$BUSYBOX" wget -q -T 5 -O - "$@" 2>&1; }
probe_dir() { docker run --rm --network "container:$RUN-dir" "$BUSYBOX" wget -q -T 5 -O - "$@" 2>&1; }

[ -f Dockerfile ] && [ -f Cargo.toml ] && [ -d crates/sharedcontext ] \
  || fail "run it from the repository root (Dockerfile, Cargo.toml and crates/ beside each other)"
version=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' Cargo.toml | head -1)
revision=${GITHUB_SHA:-$(git rev-parse HEAD 2> /dev/null || echo unknown)}
source=${GITHUB_SERVER_URL:+$GITHUB_SERVER_URL/${GITHUB_REPOSITORY:-}}
created=$(git log -1 --format=%cI 2> /dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)
platform=$(docker version -f '{{.Server.Os}}/{{.Server.Arch}}')
[ -n "$version" ] || fail "no workspace version in Cargo.toml"

echo "== build $IMAGE for $platform (version $version, revision $revision; not pushed)"
docker build --pull --platform "$platform" \
  --build-arg VERSION="$version" \
  --build-arg REVISION="$revision" \
  --build-arg SOURCE="$source" \
  --build-arg CREATED="$created" \
  -t "$IMAGE" .

echo "== inspect"
docker image inspect "$IMAGE" --format 'id {{.Id}} size {{.Size}} user {{.Config.User}} os/arch {{.Os}}/{{.Architecture}}'
size=$(docker image inspect "$IMAGE" --format '{{.Size}}')
echo "image size: $size bytes ($(((size + 524288) / 1048576)) MiB)"
[ "$(docker image inspect "$IMAGE" --format '{{.Config.User}}')" = "10001:10001" ] || fail "the image must run as 10001:10001"
[ "$(docker image inspect "$IMAGE" --format '{{index .Config.Labels "org.opencontainers.image.version"}}')" = "$version" ] || fail "version label"
[ "$(docker image inspect "$IMAGE" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')" = "$revision" ] || fail "revision label"
[ "$(docker image inspect "$IMAGE" --format '{{json .Config.Cmd}}')" = '["sharedcontext-service","--config","/etc/sharedcontext/service.json"]' ] || fail "default command"
docker image inspect "$IMAGE" --format '{{json .Config.ExposedPorts}}' | grep -q '"7411/tcp"' || fail "port 7411"
docker image inspect "$IMAGE" --format '{{.Config.StopSignal}}' | grep -q 'SIGTERM' || fail "stop signal SIGTERM"
if docker run --rm --entrypoint /bin/sh "$IMAGE" -c true > /dev/null 2>&1; then fail "the image has a shell"; fi
# 125-127: Docker could not run it (no such binary, not executable); the tool's own usage exit is fine
runnable() {
  set +e
  docker run --rm --network none "$IMAGE" "$@" < /dev/null > /dev/null 2>&1
  code=$?
  set -e
  echo "$code"
}
for b in sharedcontext-store-check ticket-mcp; do
  case $(runnable "$b" --help) in 125 | 126 | 127) fail "$b is not runnable in the image" ;; esac
done
case $(runnable sharedcontext-steward --help) in
  125 | 126 | 127) echo "the steward's tool is not in the image" ;;
  *) fail "sharedcontext-steward is in the image: the steward's key never belongs on the server" ;;
esac

echo "== seed a volume with the configs"
SC_SYSTEM_KEY=$(hex32)
SC_STEWARD_BEARER=$(hex32)
SC_SHIP_ACCESS_KEY_ID=$(hex32)
SC_SHIP_SECRET_ACCESS_KEY=$(hex32)
SC_DIRECTORY_TOKEN=$(hex32)
export SC_SYSTEM_KEY SC_STEWARD_BEARER SC_SHIP_ACCESS_KEY_ID SC_SHIP_SECRET_ACCESS_KEY SC_DIRECTORY_TOKEN
steward=$(hex32) # a placeholder steward pubkey: nothing is signed in this check
digest=$(printf %s "$SC_STEWARD_BEARER" | sha256)
# runbook §4.2: the config --init-policy reads (the `test` profile, the same system key)
cat > "$tmp/init-policy.json" << 'EOF'
{
  "format": "sharedcontext-service/1",
  "tenant": "ci",
  "data_dir": "/tmp/init-data",
  "system_key_env": "SC_SYSTEM_KEY",
  "listen": "127.0.0.1:7411"
}
EOF
# runbook §2.2 and §4.3: production, off loopback, an auth section, a `local` ship target on the volume
cat > "$tmp/service.json" << EOF
{
  "format": "sharedcontext-service/1",
  "profile": "production",
  "tenant": "ci",
  "data_dir": "/data",
  "policy_file": "policy.json",
  "system_key_env": "SC_SYSTEM_KEY",
  "listen": "0.0.0.0:7411",
  "ship": {"enabled": true, "interval_s": 1, "target": {"kind": "local", "dir": "/data/ship"}},
  "auth": {"services": {"steward-tool": {"digest": "sha256:$digest", "keys": ["$steward"], "tools": ["submit", "stats"]}}}
}
EOF
# the probes: the config above with a `gateway` section, with a tracker section the core has no
# plug-in for, and with an `s3` ship target
sed 's#^  "auth": #  "gateway": {"enabled": false},\n  "auth": #' "$tmp/service.json" > "$tmp/probe-gateway.json"
sed 's#^  "auth": #  "adapters": {"jira": {"enabled": true, "api": "http", "config": {"base_url": "https://jira.example.com"}, "adapter_key_env": "SC_SYSTEM_KEY"}},\n  "auth": #' "$tmp/service.json" > "$tmp/probe-tracker.json"
sed 's#"target": {"kind": "local", "dir": "/data/ship"}#"target": {"kind": "s3", "endpoint": "https://objects.example.com", "bucket": "sharedcontext-ci", "access_key_id_env": "SC_SHIP_ACCESS_KEY_ID", "secret_access_key_env": "SC_SHIP_SECRET_ACCESS_KEY"}#' "$tmp/service.json" > "$tmp/probe-s3.json"
# the directory probe: `test` (a loopback directory URL is allowed only there; under production it
# must be https with a host name), listening on loopback, its own store, the same policy; the
# directory at a loopback port nothing listens on. `door` makes a pass read before the first
# project (runbook §12), and `interval_s` 1 makes the first pass come one second after start.
cat > "$tmp/probe-directory.json" << EOF
{
  "format": "sharedcontext-service/1",
  "tenant": "ci",
  "data_dir": "/data/dir-probe",
  "policy_file": "policy.json",
  "system_key_env": "SC_SYSTEM_KEY",
  "listen": "127.0.0.1:7411",
  "directory": {"enabled": true, "kind": "http", "base_url": "http://127.0.0.1:9/sharedcontext-directory/v1",
                "org_id": "org-ci", "token_env": "SC_DIRECTORY_TOKEN", "interval_s": 1, "timeout_s": 2,
                "member_read": true, "door": true},
  "auth": {"services": {"steward-tool": {"digest": "sha256:$digest", "keys": ["$steward"], "tools": ["submit", "stats"]}}}
}
EOF
grep -q '"gateway"' "$tmp/probe-gateway.json" && grep -q '"jira"' "$tmp/probe-tracker.json" && grep -q '"s3"' "$tmp/probe-s3.json" || fail "probe configs"
chmod 0644 "$tmp"/*.json
docker volume create "$VOL" > /dev/null
docker create --name "$RUN-seed" -v "$VOL:/data" "$IMAGE" > /dev/null
for f in service.json init-policy.json probe-gateway.json probe-tracker.json probe-s3.json probe-directory.json; do
  docker cp "$tmp/$f" "$RUN-seed:/data/$f"
done
docker rm "$RUN-seed" > /dev/null

echo "== --init-policy"
docker run --rm --read-only --tmpfs /tmp:size=8m --network none -e SC_SYSTEM_KEY -v "$VOL:/data" "$IMAGE" \
  sharedcontext-service --init-policy /data/policy.json --steward "$steward" --config /data/init-policy.json \
  | grep -q '^wrote /data/policy.json (policy sha256:' || fail "--init-policy"

echo "== the core's own build: load probes"
# load <config>: the image's binary loads and checks the config (--init-policy: the whole load,
# then a policy written to /tmp; nothing starts, no network); prints its output, never fails
load() {
  docker run --rm --read-only --tmpfs /tmp:size=8m --network none \
    -e SC_SYSTEM_KEY -e SC_SHIP_ACCESS_KEY_ID -e SC_SHIP_SECRET_ACCESS_KEY -e SC_DIRECTORY_TOKEN \
    -v "$VOL:/data" "$IMAGE" \
    sharedcontext-service --init-policy /tmp/probe-policy.json --steward "$steward" --config "/data/$1" 2>&1 || true
}
out=$(load probe-gateway.json)
case $out in
  *'"error":"PartNotInBuild"'*'gateway'*'but no part of this build reads it'*) echo "a gateway section: refused (PartNotInBuild)" ;;
  *) echo "$out" >&2; fail "a gateway section was not refused as PartNotInBuild: is the binary the core's own?" ;;
esac
out=$(load probe-tracker.json)
case $out in
  *'"error":"TrackerNotInBuild"'*'no jira plug-in'*) echo "a tracker section other than github: refused (TrackerNotInBuild)" ;;
  *) echo "$out" >&2; fail "a tracker section other than github was not refused as TrackerNotInBuild" ;;
esac
out=$(load probe-s3.json)
case $out in
  *ShipS3NotBuilt*) echo "$out" >&2; fail "an s3 ship target was refused: the image has no s3 feature" ;;
  *'wrote /tmp/probe-policy.json'*) echo "an s3 ship target: loads" ;;
  *) echo "$out" >&2; fail "a config with an s3 ship target did not load" ;;
esac

echo "== run as a server runs it"
docker run -d --name "$RUN" --read-only --tmpfs /tmp:size=64m -e SC_SYSTEM_KEY \
  -v "$VOL:/data" "$IMAGE" sharedcontext-service --config /data/service.json > /dev/null
i=0
until docker logs "$RUN" 2> /dev/null | grep -q '^listening '; do
  i=$((i + 1))
  [ "$(docker inspect -f '{{.State.Running}}' "$RUN")" = true ] || fail "the service exited before listening"
  [ "$i" -lt 120 ] || fail "the service did not listen within 120 s"
  sleep 1
done
# an empty store records the config's policy at its first open: `matches`
docker logs "$RUN" 2>&1 | grep '"event":"store_open"' | grep -q '"store_policy":"matches"' || fail "store_open did not record the policy"
docker logs "$RUN" 2>&1 | grep '"event":"start"' | grep -q "\"version\":\"$version\"" || fail "start line without version $version"
probe http://127.0.0.1:7411/healthz | grep -q '"status":"up"' || fail "/healthz"
i=0
until probe http://127.0.0.1:7411/readyz | grep -q '"ready":true'; do
  i=$((i + 1))
  [ "$i" -lt 60 ] || fail "/readyz did not answer ready within 60 s"
  sleep 1
done
probe http://127.0.0.1:7411/readyz
echo
mcp=$(probe --header 'Content-Type: application/json' --post-data '{}' http://127.0.0.1:7411/mcp || true)
case $mcp in
  *401*) echo "/mcp without a bearer: 401" ;;
  *) fail "/mcp without a bearer did not answer 401" ;;
esac
# tools/list with the steward tool's bearer: the bearer reaches the probe by name, never on a
# command line outside it
tools=$(docker run --rm --network "container:$RUN" -e SC_STEWARD_BEARER "$BUSYBOX" sh -c \
  'wget -q -T 5 -O - --header "Authorization: Bearer $SC_STEWARD_BEARER" --header "Content-Type: application/json" --header "Accept: application/json, text/event-stream" --post-data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}" http://127.0.0.1:7411/mcp' 2>&1 || true)
case $tools in
  *'"tools"'*submit*) ;;
  *) echo "$tools" | head -c 2000 >&2; fail "/mcp tools/list with a bearer did not list the tools" ;;
esac
for t in submit draft next state claim_next; do
  echo "$tools" | grep -Eq "\"name\": *\"$t\"" || { echo "$tools" | head -c 2000 >&2; fail "tools/list has no $t"; }
done
echo "/mcp tools/list with a bearer: $(echo "$tools" | grep -Eo '"name": *"[a-z_]+"' | wc -l | tr -d ' ') tools"
probe http://127.0.0.1:7411/metrics | grep -q '^sharedcontext_head_seq' || fail "/metrics"

echo "== SIGTERM: last ship, shutdown, exit 0"
docker stop -t 60 "$RUN" > /dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' "$RUN")" = 0 ] || fail "exit code $(docker inspect -f '{{.State.ExitCode}}' "$RUN") after SIGTERM"
docker logs "$RUN" 2>&1 | grep -q '"event":"shutdown"' || fail "no shutdown line"

echo "== sharedcontext-store-check from the image"
docker run --rm --read-only --network none -v "$VOL:/data" "$IMAGE" \
  sharedcontext-store-check /data/store 0 --policy /data/policy.json | tee "$tmp/check.json"
grep -q '"pass":true' "$tmp/check.json" || fail "store check"

echo "== the HTTP directory client: an unreachable directory is an outage, not a refusal"
out=$(load probe-directory.json)
case $out in
  *'wrote /tmp/probe-policy.json'*) echo "a directory section with kind http: loads" ;;
  *) echo "$out" >&2; fail "a directory section with kind http did not load: is directory-http in the build?" ;;
esac
docker run -d --name "$RUN-dir" --read-only --tmpfs /tmp:size=64m -e SC_SYSTEM_KEY -e SC_DIRECTORY_TOKEN \
  -v "$VOL:/data" "$IMAGE" sharedcontext-service --config /data/probe-directory.json > /dev/null
i=0
until docker logs "$RUN-dir" 2> /dev/null | grep -q '^listening '; do
  i=$((i + 1))
  if [ "$(docker inspect -f '{{.State.Running}}' "$RUN-dir")" != true ]; then
    docker logs "$RUN-dir" 2>&1 | tail -40 >&2
    fail "the service with an unreachable HTTP directory exited before listening"
  fi
  [ "$i" -lt 120 ] || fail "the service with an HTTP directory did not listen within 120 s"
  sleep 1
done
i=0
until probe_dir http://127.0.0.1:7411/readyz | grep '"directory"' | grep -q '"error"'; do
  i=$((i + 1))
  if [ "$i" -ge 60 ]; then
    probe_dir http://127.0.0.1:7411/readyz >&2 || true
    docker logs "$RUN-dir" 2>&1 | tail -40 >&2
    fail "/readyz did not report the directory's failed read under degraded.directory within 60 s"
  fi
  sleep 1
done
ready=$(probe_dir http://127.0.0.1:7411/readyz)
echo "$ready"
echo
case $ready in
  *'"ready":true'*) echo "an unreachable directory: started, ready, the failed read under degraded.directory" ;;
  *) fail "/readyz is not ready with the directory down: an outage must not stop the work log" ;;
esac
docker stop -t 60 "$RUN-dir" > /dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' "$RUN-dir")" = 0 ] || fail "the directory probe's service: exit code $(docker inspect -f '{{.State.ExitCode}}' "$RUN-dir") after SIGTERM"

echo "== ok: $IMAGE ($platform, $size bytes) builds, runs as 10001:10001 and passes the smoke run"
