#!/usr/bin/env bash
# The Ozone sandbox's run driver. It runs on the sandbox's host, outside every
# container, and is the only party holding the Docker socket and touching
# the host firewall. It runs no Ozone code and no test code.
#
#   run.sh prepare <manifest sha256>
#       From a freshly synced tree, before any build: check the tree
#       against its MANIFEST (written by manifest.sh on a clean checkout),
#       then copy this script, the manifest, IMAGES, MIGRATIONS, the env
#       allowlists and the fixtures into a fresh private directory, check
#       every copy, and print the directory. Nothing in the tree runs after
#       this but the copy.
#
#   <dir>/driver/run.sh <schema|sandbox> <cairn binary> <test binary>
#       The run, from the copy. Re-checks the tree as prepare does, copies
#       the two binaries into <dir>/ro/bin, and from then on reads only its
#       own directory. Creates the run's internal networks, its Postgres
#       containers and (sandbox mode) the stubs container, starts the
#       harness (the test binary) attached to the run's networks only, and
#       serves the harness's control socket until the harness exits.
#       Everything is torn down at the end, pass or fail.
#
# The containment of every container: no Docker socket, no credential,
# no host mount but the harness's (/ro and /ctl read-only, /work its only
# writable mount) and the stubs container's (/ro read-only); non-root,
# all capabilities dropped, no new privileges, a read-only root filesystem
# with a tmpfs for scratch, resource limits, and no published port. One
# host firewall rule (nft, inet) drops every packet arriving from the
# run's bridges for the host, added once the harness's positive control
# has connected and checked by it before any Ozone code runs.
#
# The control channel (/ctl/sandbox.sock): one JSON object per line, one
# request at a time, each answered with one JSON line. The verbs:
#
#   {"verb":"gateway","state":"open"|"closed"}          both modes
#   {"verb":"start","target":T,"version":V,"env":{…}}    sandbox
#   {"verb":"stop","target":T}                           sandbox
#   {"verb":"reset"}                                     sandbox
#   {"verb":"migrate","name":N}                          schema
#   {"verb":"status"}                                    both modes
#
# T is api, daemon, ui, nginx or caddy; V a version with an IMAGES line for
# the target; every env key in the target's allowlist. Anything else (an
# unknown verb or key, a value that is not a string, a name that fails its
# pattern or its list) is refused and ends the run; no image, digest,
# mount, network, port, flag or command the harness names is honoured.
#
# Needs: docker (engine 23.0.11+ in 23.x, 25.0.5+ in 25.x, or 26.0.0+;
# no 24.x), jq 1.7+, socat, nft, sudo (for nft and for removing the
# harness's /work), sha256sum, find, ss.
#
# Environment (the developer's, never the harness's):
#   CAIRN_SANDBOX_WALL_SECS   the run's wall-clock limit (default 3600)
#   CAIRN_SANDBOX_KEEP_WORK   1: keep /work at the end of a sandbox run
#                             (a fixture run); schema runs always keep it
#   CAIRN_SANDBOX_PROBE_PORT  the host port the gateway check connects to
#                             (default: a port the host listens on)
set -euo pipefail
umask 077
export LC_ALL=C

die() {
  echo "run.sh: $*" >&2
  exit 1
}

self="$(readlink -f "${BASH_SOURCE[0]}")"
self_dir="$(dirname "$self")"

# The files a copy holds, each under driver/ by its own name.
COPY_NAMES=(run.sh MANIFEST IMAGES MIGRATIONS allow-api allow-daemon allow-ui allow-nginx allow-caddy)

# The source paths of those files, relative to the repository root.
src_of() {
  case "$1" in
    run.sh) echo "cairn-mod/tests/ozone-sandbox/run.sh" ;;
    MANIFEST) echo "cairn-mod/tests/ozone-sandbox/MANIFEST" ;;
    IMAGES) echo "cairn-mod/tests/fixtures/ozone/IMAGES" ;;
    MIGRATIONS) echo "cairn-mod/tests/fixtures/ozone/MIGRATIONS" ;;
    allow-*) echo "cairn-mod/tests/ozone-sandbox/allow/${1#allow-}" ;;
  esac
}

MANIFEST_REL="cairn-mod/tests/ozone-sandbox/MANIFEST"
FIXTURES_REL="cairn-mod/tests/fixtures/ozone"

# The manifest's line for `path`, or nothing.
manifest_hash() {
  local manifest="$1" path="$2"
  awk -v p="$path" '{ h = $1; sub(/^[0-9a-f]+  /, ""); if ($0 == p) { print h; exit } }' "$manifest"
}

# Check the tree at `root` against `manifest`: every listed file matches,
# and no non-directory entry exists that the manifest does not list, but
# the manifest itself.
check_tree() {
  local root="$1" manifest="$2"
  (cd "$root" && sha256sum --check --strict --quiet "$manifest") \
    || die "the tree does not match its manifest"
  local listed extra
  listed="$(mktemp)"
  awk '{ sub(/^[0-9a-f]+  /, ""); print "./" $0 }' "$manifest" | sort > "$listed"
  extra="$(cd "$root" && find . ! -type d ! -path "./$MANIFEST_REL" | sort | comm -23 - "$listed")"
  rm -f "$listed"
  [ -z "$extra" ] || die "the tree holds files the manifest does not list: $(head -n 5 <<< "$extra")"
}

prepare() {
  local digest="$1"
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die "prepare: the digest is 64 hex characters"
  local root
  root="$(readlink -f "$self_dir/../../..")"
  local manifest="$root/$MANIFEST_REL"
  [ -f "$manifest" ] || die "prepare: no MANIFEST (run manifest.sh on a clean checkout before the sync)"
  [ "$(sha256sum < "$manifest" | cut -d' ' -f1)" = "$digest" ] \
    || die "prepare: the manifest's SHA-256 is not the digest given"
  check_tree "$root" "$manifest"

  local dir
  dir="$(mktemp -d)"
  chmod 0700 "$dir"
  mkdir "$dir/driver" "$dir/ro" "$dir/ro/fixtures" "$dir/ro/bin" "$dir/ctl"
  chmod 0700 "$dir/driver"
  chmod 0755 "$dir/ro" "$dir/ro/fixtures" "$dir/ro/bin" "$dir/ctl"
  local name src want got
  for name in "${COPY_NAMES[@]}"; do
    src="$(src_of "$name")"
    [ -f "$root/$src" ] || continue
    cp -- "$root/$src" "$dir/driver/$name"
    want="$(manifest_hash "$manifest" "$src")"
    [ "$name" = MANIFEST ] && want="$digest"
    got="$(sha256sum < "$dir/driver/$name" | cut -d' ' -f1)"
    [ -n "$want" ] && [ "$want" = "$got" ] || die "prepare: the copy of $src does not match"
  done
  chmod 0500 "$dir/driver/run.sh"
  printf '%s\n' "$root" > "$dir/driver/TREE"
  # The fixtures the sandbox tests read, at their paths below
  # tests/fixtures/ozone/.
  local rel sub
  while IFS= read -r rel; do
    sub="${rel#"$FIXTURES_REL"/}"
    mkdir -p "$dir/ro/fixtures/$(dirname "$sub")"
    cp -- "$root/$rel" "$dir/ro/fixtures/$sub"
    got="$(sha256sum < "$dir/ro/fixtures/$sub" | cut -d' ' -f1)"
    [ "$(manifest_hash "$manifest" "$rel")" = "$got" ] || die "prepare: the copy of $rel does not match"
    chmod 0444 "$dir/ro/fixtures/$sub"
  done < <(awk '{ sub(/^[0-9a-f]+  /, ""); print }' "$manifest" | grep -F -e "$FIXTURES_REL/" || true)
  find "$dir/ro/fixtures" -type d -exec chmod 0755 {} +
  echo "$dir"
}

if [ "${1:-}" = prepare ]; then
  [ "$#" -eq 2 ] || die "usage: run.sh prepare <manifest sha256>"
  prepare "$2"
  exit 0
fi

# ---------------------------------------------------------------- the run

[ "$#" -eq 3 ] || die "usage: <dir>/driver/run.sh <schema|sandbox> <cairn> <test binary>"
mode="$1"
case "$mode" in schema | sandbox) ;; *) die "the mode is schema or sandbox" ;; esac
[ "$(basename "$self_dir")" = driver ] && [ -f "$self_dir/TREE" ] \
  || die "the run starts only from the copy prepare made (<dir>/driver/run.sh)"
D="$self_dir"
DIR="$(dirname "$D")"
tree="$(cat "$D/TREE")"
check_tree "$tree" "$D/MANIFEST"

# The binaries, copied in and logged; from here on only $DIR is read.
install -m 0555 -- "$2" "$DIR/ro/bin/cairn"
install -m 0555 -- "$3" "$DIR/ro/bin/ozone-sandbox"
chmod 0755 "$DIR/ro/bin"
echo "==> binaries:"
(cd "$DIR/ro/bin" && sha256sum cairn ozone-sandbox)

# --- the host's tools

jq_version="$(jq --version 2>/dev/null || true)"
[[ "$jq_version" =~ ^jq-1\.([0-9]+) ]] && [ "${BASH_REMATCH[1]}" -ge 7 ] \
  || die "jq 1.7 or later is needed (--raw-output0), found ${jq_version:-none}"
command -v socat >/dev/null || die "socat is needed (the control socket)"
command -v nft >/dev/null || die "nft is needed (the host firewall rule)"

engine="$(docker version --format '{{.Server.Version}}')"
[[ "$engine" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+) ]] || die "cannot read the Docker engine version: $engine"
e_major="${BASH_REMATCH[1]}" e_minor="${BASH_REMATCH[2]}" e_patch="${BASH_REMATCH[3]}"
engine_ok=false
case "$e_major" in
  23) [ "$e_minor" -gt 0 ] || [ "$e_patch" -ge 11 ] && engine_ok=true ;;
  24) engine_ok=false ;;
  25) [ "$e_minor" -gt 0 ] || [ "$e_patch" -ge 5 ] && engine_ok=true ;;
  *) [ "$e_major" -ge 26 ] && engine_ok=true ;;
esac
$engine_ok || die "Docker engine $engine forwards an internal network's DNS (CVE-2024-29018); 23.0.11+, 25.0.5+ or 26.0.0+ is needed"

# --- the pinned images

# The image of `target` at `version`, from the copy of IMAGES, or nothing.
image_of() {
  awk -v t="$1" -v v="$2" '$1 == t && $2 == v && NF == 3 { print $3; exit }' "$D/IMAGES"
}

pulled=()
pull() {
  local ref="$1"
  [[ "$ref" =~ ^[a-z0-9./_-]+(:[0-9]+)?[a-z0-9./_-]*@sha256:[0-9a-f]{64}$ ]] \
    || die "IMAGES holds a line that is not pinned by digest: $ref"
  local p
  for p in "${pulled[@]}"; do [ "$p" = "$ref" ] && return 0; done
  docker pull --quiet "$ref" >/dev/null
  local digest="${ref##*@}"
  docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" \
    | grep -q -F "@$digest" || die "the pulled image's digest differs from $ref"
  pulled+=("$ref")
}

pg_image="$(image_of postgres latest)"
hpg_image="$(image_of harness-pg latest)"
[ -n "$pg_image" ] || die "IMAGES has no postgres line"
[ "$mode" = schema ] || [ -n "$hpg_image" ] || die "IMAGES has no harness-pg line"
pull "$pg_image"
[ "$mode" = schema ] || pull "$hpg_image"

# --- the run's names

run_id="$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
prefix="cairn-sbx-$run_id"
LABEL="cairn.sandbox=$run_id"
wall_secs="${CAIRN_SANDBOX_WALL_SECS:-3600}"
[[ "$wall_secs" =~ ^[0-9]+$ ]] || die "CAIRN_SANDBOX_WALL_SECS is a number of seconds"
nft_table="cairn_sbx_$run_id"
work="$DIR/work-$run_id"
sock="$DIR/ctl/sandbox.sock"
fw_added=false
socat_pid=""
harness=""

# Every container, all of this list's flags, set here alone.
CONTAIN=(--label "$LABEL" --cap-drop ALL --security-opt no-new-privileges
  --read-only --tmpfs /tmp:rw,nosuid,nodev,size=256m
  --memory 2g --cpus 2 --pids-limit 512)
OZONE_USER=(--user 65534:65534)
# The Postgres images run as their own non-root user.
PG_USER=(--user 999:999)

teardown() {
  local rc=$?
  set +e
  [ -n "$socat_pid" ] && kill "$socat_pid" 2>/dev/null
  local ids
  ids="$(docker ps -aq --filter "label=$LABEL")"
  [ -n "$ids" ] && docker rm -f $ids >/dev/null 2>&1
  local net
  for net in $(docker network ls -q --filter "label=$LABEL"); do
    docker network rm "$net" >/dev/null 2>&1
  done
  for vol in $(docker volume ls -q --filter "label=$LABEL"); do
    docker volume rm "$vol" >/dev/null 2>&1
  done
  $fw_added && sudo nft delete table inet "$nft_table"
  rm -f "$sock"
  if [ -d "$work" ]; then
    if [ "$mode" = sandbox ] && [ "${CAIRN_SANDBOX_KEEP_WORK:-}" != 1 ]; then
      sudo rm -rf -- "$work"
    else
      echo "==> kept the run's output in $work (take files with sudo cp -P, then sudo rm -rf it)"
    fi
  fi
  exit "$rc"
}
trap teardown EXIT
trap 'exit 130' INT TERM

# --- networks

bridges=()
make_net() {
  local name="$1" bridge="$2"
  docker network create --internal --label "$LABEL" \
    -o "com.docker.network.bridge.name=$bridge" "$name" >/dev/null
  bridges+=("$bridge")
}
gateway_of() {
  docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}' "$1"
}

if [ "$mode" = sandbox ]; then
  run_net="$prefix-run"
  harness_net="$prefix-harness"
  make_net "$run_net" "cs${run_id}r"
  make_net "$harness_net" "cs${run_id}h"
  nets=("$run_net" "$harness_net")
else
  run_net="$prefix-schema"
  make_net "$run_net" "cs${run_id}s"
  nets=("$run_net")
fi

probe_port="${CAIRN_SANDBOX_PROBE_PORT:-}"
if [ -z "$probe_port" ]; then
  probe_port="$(ss -ltnH | awk '{ n = split($4, a, ":"); if ($4 ~ /^(0\.0\.0\.0|\*|\[::\]):/) { print a[n]; exit } }')"
fi
[[ "$probe_port" =~ ^[0-9]+$ ]] || die "no host port to probe; set CAIRN_SANDBOX_PROBE_PORT"
gateways=""
for net in "${nets[@]}"; do
  gw="$(gateway_of "$net")"
  [ -n "$gw" ] || die "the network $net has no gateway address"
  [[ "$gw" == *:* ]] && gw="[$gw]"
  gateways+="${gateways:+,}$gw:$probe_port"
done

# --- the Postgres containers

pg_volume="$prefix-pg"
start_ozone_pg() {
  docker volume create --label "$LABEL" "$pg_volume" >/dev/null
  docker run -d --name "$prefix-ozone-pg" --network "$run_net" --network-alias ozone-pg \
    "${CONTAIN[@]}" "${PG_USER[@]}" --tmpfs /var/run/postgresql:rw,uid=999,gid=999 \
    -v "$pg_volume:/var/lib/postgresql/data" \
    -e POSTGRES_USER=ozone -e POSTGRES_PASSWORD=ozone -e POSTGRES_DB=ozone \
    "$pg_image" >/dev/null
  wait_pg "$prefix-ozone-pg" ozone
}
wait_pg() {
  local i
  for i in $(seq 1 120); do
    if docker exec "$1" pg_isready -h 127.0.0.1 -U "$2" -d "$2" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  die "$1 did not accept connections"
}
start_ozone_pg
if [ "$mode" = sandbox ]; then
  docker run -d --name "$prefix-harness-pg" --network "$harness_net" --network-alias harness-pg \
    "${CONTAIN[@]}" "${PG_USER[@]}" --tmpfs /var/run/postgresql:rw,uid=999,gid=999 \
    --tmpfs /var/lib/postgresql/data:rw,uid=999,gid=999,size=2g \
    -e POSTGRES_USER=cairn -e POSTGRES_PASSWORD=cairn -e POSTGRES_DB=cairn \
    "$hpg_image" -c max_connections=200 -c fsync=off >/dev/null
  wait_pg "$prefix-harness-pg" cairn
fi

# --- the stubs container (sandbox mode)

# The names the stubs container answers by on the run's network, beside
# `stubs`: the did:web host and the CDN APIs' fixed hosts.
WEB_HOSTS=(labeler.sandbox.test)
if [ "$mode" = sandbox ]; then
  aliases=(--network-alias stubs --network-alias api.bunny.net --network-alias cloudfront.amazonaws.com)
  names=()
  for h in "${WEB_HOSTS[@]}"; do
    aliases+=(--network-alias "$h")
    names+=(--tls-name "$h")
  done
  docker run -d --name "$prefix-stubs" --network "$run_net" "${aliases[@]}" \
    "${CONTAIN[@]}" "${OZONE_USER[@]}" --sysctl net.ipv4.ip_unprivileged_port_start=0 \
    -v "$DIR/ro:/ro:ro" --entrypoint /ro/bin/cairn "$pg_image" \
    stubs --base 0.0.0.0:7100 --https 0.0.0.0:443 --tls-ca-out /tmp/cairn-stub-ca.pem \
    "${names[@]}" >/dev/null
fi

# --- the harness

mkdir "$work"
sudo chown 65534:65534 "$work"
sudo chmod 0700 "$work"

# The harness test binary's arguments are the driver's, never the
# harness's: the whole sandbox module, or the column inventory alone.
SCHEMA_TEST="ozone_sandbox::columns::the_column_inventory_matches_every_migration"
if [ "$mode" = sandbox ]; then
  harness_args=(ozone_sandbox:: --test-threads 1)
else
  harness_args=("$SCHEMA_TEST" --exact --test-threads 1)
fi

harness="$prefix-harness"
docker create --name "$harness" --network "$run_net" --network-alias harness \
  "${CONTAIN[@]}" "${OZONE_USER[@]}" \
  -v "$DIR/ro:/ro:ro" -v "$DIR/ctl:/ctl:ro" -v "$work:/work" \
  -e "CAIRN_SANDBOX_MODE=$mode" -e "CAIRN_SANDBOX_GATEWAYS=$gateways" \
  -e "DATABASE_URL=postgres://cairn:cairn@harness-pg:5432/cairn" \
  -e "OZONE_PG_URL=postgres://ozone:ozone@ozone-pg:5432/ozone" \
  -e "HOME=/work" -e "TMPDIR=/tmp" \
  --entrypoint /ro/bin/ozone-sandbox "$pg_image" "${harness_args[@]}" >/dev/null
[ "$mode" = sandbox ] && docker network connect "$harness_net" "$harness"

# --- the control socket

rm -f "$sock"
coproc CTL { socat "UNIX-LISTEN:$sock,mode=0666,unlink-early" STDIO; }
socat_pid="$CTL_PID"
# The channel's ends, kept past the coprocess's exit (bash unsets CTL then).
exec {ctl_in}<&"${CTL[0]}" {ctl_out}>&"${CTL[1]}"
for _ in $(seq 1 50); do [ -S "$sock" ] && break; sleep 0.1; done
[ -S "$sock" ] || die "the control socket was not made"

docker start "$harness" >/dev/null
echo "==> run $run_id ($mode): harness started"

# --- the verbs

gateway_state=none       # none, open, closed
last_migrated=""
declare -A started=()    # target -> container name

answer() { printf '%s\n' "$1" >&"$ctl_out"; }
refuse() {
  answer "$(jq -cn --arg e "$1" '{ok: false, error: $e}')"
  die "refused a request: $1"
}

allowed() { grep -q -x -F -e "$2" "$D/allow-$1" 2>/dev/null; }

ozone_cmd() {
  # The image's own command with the CA file written first, so no mount is
  # needed; daemon.js in place of api.js for the daemon.
  local entry="$1"
  echo 'umask 077; printf "%s" "${CAIRN_SANDBOX_CA_PEM:-}" > /tmp/run-ca.pem; '\
"export NODE_EXTRA_CA_CERTS=/tmp/run-ca.pem; unset CAIRN_SANDBOX_CA_PEM; "\
"cd /app/services/ozone && exec node --enable-source-maps $entry"
}

front_cmd() {
  case "$1" in
    nginx) echo 'printf "%s" "$CAIRN_FRONT_CONF" > /etc/nginx/conf.d/cairn.conf; unset CAIRN_FRONT_CONF; exec nginx -g "daemon off;"' ;;
    caddy) echo 'printf "%s" "$CAIRN_FRONT_CONF" > /etc/caddy/Caddyfile; unset CAIRN_FRONT_CONF; exec caddy run --config /etc/caddy/Caddyfile --adapter caddyfile' ;;
  esac
}

do_start() {
  local target="$1" version="$2"
  shift 2
  local envs=("$@")
  [ -z "${started[$target]:-}" ] || refuse "$target is already started"
  local image
  image="$(image_of "$( [ "$target" = daemon ] && echo api || echo "$target")" "$version")"
  [ -n "$image" ] || refuse "no IMAGES line for $target $version"
  pull "$image"
  local name="$prefix-$target" alias args=()
  case "$target" in
    api) alias=ozone-api ;;
    daemon) alias=ozone-daemon ;;
    ui) alias=ozone-ui ;;
    nginx | caddy) alias="$target" ;;
  esac
  local e
  for e in "${envs[@]}"; do args+=(--env "$e"); done
  case "$target" in
    api | daemon)
      local entry=api.js
      [ "$target" = daemon ] && entry=daemon.js
      docker run -d --name "$name" --network "$run_net" --network-alias "$alias" \
        "${CONTAIN[@]}" "${OZONE_USER[@]}" "${args[@]}" \
        --entrypoint sh "$image" -c "$(ozone_cmd "$entry")" >/dev/null ;;
    ui)
      docker run -d --name "$name" --network "$run_net" --network-alias "$alias" \
        "${CONTAIN[@]}" "${OZONE_USER[@]}" "${args[@]}" "$image" >/dev/null ;;
    nginx)
      docker run -d --name "$name" --network "$run_net" --network-alias "$alias" \
        "${CONTAIN[@]}" "${OZONE_USER[@]}" --tmpfs /etc/nginx/conf.d:rw,size=1m \
        --tmpfs /var/cache/nginx:rw,size=64m --tmpfs /var/run:rw,size=1m \
        "${args[@]}" --entrypoint sh "$image" -c "$(front_cmd nginx)" >/dev/null ;;
    caddy)
      docker run -d --name "$name" --network "$run_net" --network-alias "$alias" \
        "${CONTAIN[@]}" "${OZONE_USER[@]}" --tmpfs /etc/caddy:rw,size=1m \
        --tmpfs /data:rw,size=64m --tmpfs /config:rw,size=1m \
        "${args[@]}" --entrypoint sh "$image" -c "$(front_cmd caddy)" >/dev/null ;;
  esac
  started[$target]="$name"
  [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || refuse "$target exited at start"
  answer "$(jq -cn --arg t "$target" '{ok: true, started: $t}')"
}

do_stop() {
  local target="$1" name="${started[$1]:-}"
  [ -n "$name" ] || refuse "$target is not started"
  docker stop -t 10 "$name" >/dev/null
  docker rm "$name" >/dev/null
  unset "started[$target]"
  answer "$(jq -cn --arg t "$target" '{ok: true, stopped: $t}')"
}

do_reset() {
  local t
  for t in "${!started[@]}"; do
    docker rm -f "${started[$t]}" >/dev/null
    unset "started[$t]"
  done
  docker rm -f "$prefix-ozone-pg" >/dev/null
  docker volume rm "$pg_volume" >/dev/null
  start_ozone_pg
  answer '{"ok":true,"reset":true}'
}

do_migrate() {
  local name="$1"
  grep -q -x -F -e "$name" "$D/MIGRATIONS" || refuse "$name is not in MIGRATIONS"
  local pos last_pos=0
  pos="$(grep -n -x -F -e "$name" "$D/MIGRATIONS" | cut -d: -f1)"
  [ -n "$last_migrated" ] && last_pos="$(grep -n -x -F -e "$last_migrated" "$D/MIGRATIONS" | cut -d: -f1)"
  [ "$pos" -gt "$last_pos" ] || refuse "$name is not later than $last_migrated"
  local image
  image="$(image_of api latest)"
  [ -n "$image" ] || refuse "no IMAGES line for api latest"
  pull "$image"
  # The migrator: Ozone's own Database.migrateToOrThrow, from the latest
  # image, as its command's argument (never a mount).
  local script="const { Database } = await import('@atproto/ozone');
const db = new Database({ url: process.env.OZONE_DB_POSTGRES_URL, schema: process.env.OZONE_DB_POSTGRES_SCHEMA || undefined });
await db.migrateToOrThrow(process.argv[1]);
await db.close();"
  docker network disconnect "$run_net" "$harness" >/dev/null
  set +e
  docker run --name "$prefix-migrator" --network "$run_net" \
    "${CONTAIN[@]}" "${OZONE_USER[@]}" \
    -e "OZONE_DB_POSTGRES_URL=postgres://ozone:ozone@ozone-pg:5432/ozone" \
    -w /app/services/ozone --entrypoint node "$image" \
    --input-type=module -e "$script" "$name" >/dev/null 2>&1
  local rc=$?
  set -e
  docker rm -f "$prefix-migrator" >/dev/null 2>&1 || true
  docker network connect "$run_net" "$harness" >/dev/null
  last_migrated="$name"
  answer "$(jq -cn --arg n "$name" --argjson rc "$rc" '{ok: true, migrated: $n, exitCode: $rc}')"
}

do_status() {
  local out='{}' t name state code
  for t in api daemon ui nginx caddy; do
    name="${started[$t]:-}"
    [ -n "$name" ] || continue
    state="$(docker inspect -f '{{.State.Status}}' "$name" 2>/dev/null || echo gone)"
    code="$(docker inspect -f '{{.State.ExitCode}}' "$name" 2>/dev/null || echo null)"
    [ "$state" = running ] || state=exited
    out="$(jq -c --arg t "$t" --arg s "$state" --argjson c "$code" '.[$t] = {state: $s, exitCode: $c}' <<< "$out")"
  done
  answer "$(jq -cn --argjson targets "$out" --arg m "$last_migrated" \
    '{ok: true, targets: $targets, lastMigrated: (if $m == "" then null else $m end)}')"
}

add_firewall() {
  local list
  list="$(printf '"%s", ' "${bridges[@]}")"
  sudo nft add table inet "$nft_table"
  fw_added=true
  sudo nft add chain inet "$nft_table" input '{ type filter hook input priority -10 ; policy accept ; }'
  sudo nft add rule inet "$nft_table" input iifname "{ ${list%, } }" drop
}

# One request: parsed into fields by jq --raw-output0 (so a value is one
# element whatever newlines it holds; a NUL ends the run), each checked.
handle() {
  local line="$1"
  jq -e 'type == "object" and (.verb | type == "string")' <<< "$line" >/dev/null 2>&1 \
    || refuse "not a request object"
  local verb
  verb="$(jq -j '.verb' <<< "$line")"
  [[ "$verb" =~ ^[a-z]+$ ]] || refuse "bad verb"
  local keys fields=()
  case "$verb" in
    gateway) keys='["state","verb"]' ;;
    start) keys='["env","target","verb","version"]' ;;
    stop) keys='["target","verb"]' ;;
    reset | status) keys='["verb"]' ;;
    migrate) keys='["name","verb"]' ;;
    *) refuse "unknown verb $verb" ;;
  esac
  jq -e --argjson k "$keys" '(keys == $k)
      and ([to_entries[] | select(.key != "env") | .value | type == "string"] | all)
      and ((.env // {}) | type == "object" and ([.[] | type == "string"] | all))' \
    <<< "$line" >/dev/null 2>&1 || refuse "the request's keys or values are not $verb's"
  if [ "$gateway_state" != closed ] && [ "$verb" != gateway ]; then
    refuse "no verb before the gateway check"
  fi
  case "$verb" in
    gateway)
      local state
      state="$(jq -j '.state' <<< "$line")"
      if [ "$gateway_state" = none ] && [ "$state" = open ]; then
        add_firewall
        gateway_state=open
        answer '{"ok":true,"firewall":"added"}'
      elif [ "$gateway_state" = open ] && [ "$state" = closed ]; then
        gateway_state=closed
        answer '{"ok":true,"gateway":"closed"}'
      else
        refuse "gateway $state out of order"
      fi ;;
    start)
      [ "$mode" = sandbox ] || refuse "start in schema mode"
      local parsed
      parsed="$(mktemp)"
      jq --raw-output0 '.target, .version, (.env | to_entries[] | .key, .value)' <<< "$line" > "$parsed" \
        || { rm -f "$parsed"; refuse "a value holds a NUL"; }
      mapfile -d '' -t fields < "$parsed"
      rm -f "$parsed"
      local target="${fields[0]}" version="${fields[1]}"
      [[ "$target" =~ ^(api|daemon|ui|nginx|caddy)$ ]] || refuse "bad target"
      [[ "$version" =~ ^(latest|_[0-9]{8}T[0-9]{9}Z)$ ]] || refuse "bad version"
      local i envs=() k v
      for ((i = 2; i + 1 < ${#fields[@]}; i += 2)); do
        k="${fields[i]}" v="${fields[i + 1]}"
        [[ "$k" =~ ^[A-Z][A-Z0-9_]*$ ]] || refuse "bad env key"
        allowed "$target" "$k" || refuse "$k is not in $target's allowlist"
        if [[ "$v" == *$'\n'* ]] && [ "$k" != CAIRN_SANDBOX_CA_PEM ] && [ "$k" != CAIRN_FRONT_CONF ]; then
          refuse "$k holds a line feed"
        fi
        envs+=("$k=$v")
      done
      do_start "$target" "$version" "${envs[@]}" ;;
    stop)
      [ "$mode" = sandbox ] || refuse "stop in schema mode"
      local target
      target="$(jq -j '.target' <<< "$line")"
      [[ "$target" =~ ^(api|daemon|ui|nginx|caddy)$ ]] || refuse "bad target"
      do_stop "$target" ;;
    reset)
      [ "$mode" = sandbox ] || refuse "reset in schema mode"
      do_reset ;;
    migrate)
      [ "$mode" = schema ] || refuse "migrate in sandbox mode"
      local name
      name="$(jq -j '.name' <<< "$line")"
      [[ "$name" =~ ^_[0-9]{8}T[0-9]{9}Z$ ]] || refuse "bad migration name"
      do_migrate "$name" ;;
    status) do_status ;;
  esac
}

started_at=$SECONDS
while true; do
  if (( SECONDS - started_at > wall_secs )); then
    die "the run passed its wall-clock limit (${wall_secs}s)"
  fi
  if IFS= read -r -t 5 req <&"$ctl_in"; then
    handle "$req"
  else
    rc=$?
    if [ "$rc" -le 128 ]; then
      break   # the harness closed the channel
    fi
    [ "$(docker inspect -f '{{.State.Running}}' "$harness")" = true ] || break
  fi
done

code="$(docker wait "$harness")"
echo "==> harness output:"
docker logs "$harness" 2>&1 | tail -n 300
echo "==> run $run_id ($mode): the harness exited $code"
[ "$code" = 0 ]
