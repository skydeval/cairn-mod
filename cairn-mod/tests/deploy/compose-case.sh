#!/usr/bin/env bash
# The compose setup's case, on a host with Docker and Docker Compose 2.24 or
# later: deploy/docker-compose.yml, with a configuration made from
# deploy/cairn.example.toml as the install steps make it, builds the image
# and brings cairn, Postgres and Caddy up on a new host's empty volumes.
# cairn migrates, names CAIRN_OWNER the owner, finds its key directory
# usable and becomes healthy; Caddy routes the two hosts as the Caddyfile
# says; a restart and a one-off command work against the same volumes.
#
# Usage: bash tests/deploy/compose-case.sh <crate folder>
#
# It runs as its own compose project (cairn-compose-case), publishes no
# port, and removes its containers, volumes, network and image at the end.
# It never touches another project's. The stack differs from an install in
# three ways, all in an override file: the configuration folder is a
# temporary one, Caddy publishes no port, and Caddy serves the two hosts
# over plain HTTP (no certificate is asked for). The relay log is off, so
# no firehose is read.
set -euo pipefail

crate="$(cd "$1" && pwd)"
project="cairn-compose-case"
work="$(mktemp -d)"
fail=0

dc() {
  docker compose -p "$project" --env-file "$work/.env" \
    -f "$crate/deploy/docker-compose.yml" -f "$work/override.yml" "$@"
}

cleanup() {
  dc down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
  # The key files belong to the image's user.
  docker run --rm -v "$work:/w" alpine:3 rm -rf /w/config >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

check() {
  if [ "$1" = ok ]; then echo "PASS: $2"; else echo "FAIL: $2"; fail=1; fi
}

# The install steps: the configuration from the example, the three keys
# owned by the image's user, and .env.
mkdir -p "$work/config"
cp "$crate/deploy/cairn.example.toml" "$work/config/cairn.toml"
printf '\n[relays]\nurls = []\n' >>"$work/config/cairn.toml"
for k in label private-label oauth; do
  od -An -tx1 -N32 /dev/urandom | tr -d ' \n' >"$work/config/$k.key"
  chmod 0600 "$work/config/$k.key"
done
chmod 0755 "$work" "$work/config"
chmod 0644 "$work/config/cairn.toml"
docker run --rm -v "$work/config:/c" alpine:3 \
  chown 1000:1000 /c/label.key /c/private-label.key /c/oauth.key
public=cairn.example.com
twin=cairn-kry.example.com
owner=did:web:owner.example.com
cat >"$work/.env" <<EOF
CAIRN_DOMAIN=http://$public
CAIRN_PRIVATE_DOMAIN=http://$twin
POSTGRES_PASSWORD=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
CAIRN_OWNER=$owner
EOF
cat >"$work/override.yml" <<EOF
services:
  cairn:
    volumes:
      - $work/config:/etc/cairn:ro
  caddy:
    ports: !reset []
EOF

health() {
  local id
  id="$(dc ps -q cairn)"
  [ -n "$id" ] && docker inspect -f '{{.State.Health.Status}}' "$id" 2>/dev/null || echo none
}
wait_healthy() {
  for _ in $(seq 1 100); do
    if [ "$(health)" = healthy ]; then return 0; fi
    sleep 3
  done
  return 1
}
# The status line of a GET through Caddy, as the host $1.
status() {
  { dc exec -T caddy wget -S -q -O /dev/null --header "Host: $1" "http://127.0.0.1$2" 2>&1 || true; } \
    | sed -n 's/.*HTTP\/[0-9.]* \([0-9][0-9][0-9]\).*/\1/p' | head -n 1
}
psql() { dc exec -T postgres psql -v ON_ERROR_STOP=1 -qAt -U cairn -d cairn "$@"; }

echo "==> docker compose up (builds the image)"
dc up -d --build --quiet-pull >"$work/up.log" 2>&1 || { tail -n 60 "$work/up.log"; check no "docker compose up"; exit 1; }
check ok "docker compose up on empty volumes"

echo "==> cairn starts"
if wait_healthy; then
  check ok "cairn is healthy (its sign-in page answers 200)"
else
  check no "cairn is $(health)"
  dc logs --no-color cairn 2>&1 | tail -n 60
  exit 1
fi
logs="$(dc logs --no-color cairn 2>&1)"
grep -q 'migrations_applied' <<<"$logs" && check ok "the entrypoint migrated before serving" \
  || check no "no migrations_applied in the log"
grep -q 'naming CAIRN_OWNER' <<<"$logs" && check ok "the empty database took CAIRN_OWNER" \
  || check no "CAIRN_OWNER was not used"
[ "$(psql -c "SELECT count(*) FROM member WHERE did = '$owner'")" = 1 ] \
  && check ok "the owner is on the roster" || check no "the owner is not on the roster"

echo "==> the key directory"
got="$(dc exec -T cairn stat -c '%u %a' /var/lib/cairn/labeler-keys)"
[ "$got" = "1000 700" ] && check ok "the key volume is owned by the image's user, mode 0700" \
  || check no "the key volume is '$got'"
grep -q 'labeler_key_dir_unusable' <<<"$logs" && check no "cairn found the key directory unusable" \
  || check ok "cairn found the key directory usable"
n="$(dc exec -T cairn sh -c 'ls /var/lib/cairn/labeler-keys | grep -c "\.identity$"' || true)"
[ "${n:-0}" -ge 2 ] && check ok "cairn wrote the primary pair's files into it ($n)" \
  || check no "cairn wrote ${n:-0} identity files into the key directory"

echo "==> through Caddy"
s="$(status "$public" /ui/login)"
[ "$s" = 200 ] && check ok "the public host serves the sign-in page" || check no "the public host's /ui/login: $s"
s="$(status "$public" /metrics)"
[ "$s" = 200 ] && check ok "the public host serves /metrics" || check no "the public host's /metrics: $s"
doc="$(dc exec -T caddy wget -q -O - --header "Host: $twin" http://127.0.0.1/.well-known/did.json || true)"
grep -q "did:web:$twin" <<<"$doc" && check ok "the twin's host serves the twin's DID document" \
  || check no "the twin's DID document: $doc"
s="$(status "$twin" /ui/login)"
[ "$s" = 404 ] && check ok "the twin's host answers 404 to the UI" || check no "the twin's /ui/login: $s"
for m in com.atproto.label.queryLabels tools.cairn.labeler.getPrivateProfile; do
  s="$(status "$twin" "/xrpc/$m")"
  [ "$s" = 401 ] && check ok "the twin's host passes $m to cairn (401 without prism's token)" \
    || check no "the twin's $m: $s"
done

echo "==> a one-off command and a restart"
if dc run --rm -T cairn admin status >"$work/status.out" 2>&1; then
  check ok "cairn admin status runs with the service's mounts"
else
  check no "cairn admin status failed"
  tail -n 20 "$work/status.out"
fi
dc restart cairn >/dev/null 2>&1
if wait_healthy; then
  check ok "cairn is healthy again after a restart"
else
  check no "after a restart cairn is $(health)"
  dc logs --no-color cairn 2>&1 | tail -n 40
fi
[ "$(psql -c "SELECT count(*) FROM member")" = 1 ] \
  && check ok "the restart named no one (CAIRN_OWNER is read on an empty database only)" \
  || check no "the roster changed on a restart"

if [ "$fail" = 0 ]; then echo "==> compose case passed"; else echo "==> compose case FAILED"; exit 1; fi
