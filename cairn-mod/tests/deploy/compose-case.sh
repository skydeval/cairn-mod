#!/usr/bin/env bash
# The compose setup's case, on a host with Docker and Docker Compose 2.24 or
# later: deploy/docker-compose.yml as shipped, with only the domain set,
# builds the image and brings cairn, Postgres and Caddy up on a new host's
# empty volumes. cairn starts in setup mode and prints a setup key; the
# wizard is driven through Caddy over HTTPS with that key; cairn then
# carries on as a normal instance with the owner on the roster, its key
# directory usable, and Caddy told about Cloudflare's proxy. Caddy routes
# the two hosts as the Caddyfile says; a restart and a one-off command work
# against the same volumes.
#
# Usage: bash tests/deploy/compose-case.sh <crate folder>
#
# It runs as its own compose project (cairn-compose-case), publishes no
# port, and removes its containers, volumes, network and image at the end.
# It never touches another project's. The stack differs from an install in
# an override file only: the domain is a test name (so Caddy serves its
# internal certificate: no public one can be issued for it), the
# configuration folder is a temporary one, Caddy publishes no port, and the
# twin's host is served over plain HTTP. The wizard turns the relay log off,
# so no firehose is read. Requests are made from a curl container on the
# project's network.
set -euo pipefail

crate="$(cd "$1" && pwd)"
project="cairn-compose-case"
net="${project}_cairn"
curl_image="curlimages/curl:8.10.1"
work="$(mktemp -d)"
fail=0

dc() {
  docker compose -p "$project" --env-file "$work/.env" \
    -f "$crate/deploy/docker-compose.yml" -f "$work/override.yml" "$@"
}

cleanup() {
  dc down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
  docker run --rm -v "$work:/w" alpine:3 rm -rf /w/config /w/curl >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

check() {
  if [ "$1" = ok ]; then echo "PASS: $2"; else echo "FAIL: $2"; fail=1; fi
}

public=cairn-case.test
twin=kry.cairn-case.test
owner=did:web:owner.example.com
mkdir -p "$work/config/proxy" "$work/curl"
chmod 0755 "$work" "$work/config" "$work/config/proxy"
chmod 0777 "$work/curl"
cat >"$work/.env" <<EOF
CAIRN_KRYPHOCRON_DOMAIN=http://$twin
EOF
cat >"$work/override.yml" <<EOF
services:
  cairn:
    environment:
      CAIRN_DOMAIN: $public
    volumes:
      - $work/config:/etc/cairn:ro
  caddy:
    ports: !reset []
    environment:
      CAIRN_DOMAIN: $public
    volumes:
      - $work/config/proxy:/etc/cairn-proxy:ro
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
# curl on the project's network, with the wizard's cookie jar; the public
# host's name leads to Caddy.
curl_() {
  docker run --rm --network "$net" -v "$work/curl:/c" "$curl_image" -sk --max-time 30 \
    --connect-to "$public:443:caddy:443" --connect-to "$public:80:caddy:80" \
    -b /c/jar -c /c/jar "$@" || true
}
code() { curl_ -o /dev/null -w '%{http_code}' "$@"; }
# The status of a GET over plain HTTP through Caddy, as the host $1.
status() { code -H "Host: $1" "http://caddy$2"; }
psql() { dc exec -T postgres psql -v ON_ERROR_STOP=1 -qAt -U cairn -d cairn "$@"; }
wait_code() {
  # wait_code <code> <url>: until the URL answers with the code.
  for _ in $(seq 1 60); do
    if [ "$(code "$2")" = "$1" ]; then return 0; fi
    sleep 3
  done
  return 1
}

echo "==> docker compose up (builds the image)"
dc up -d --build --quiet-pull >"$work/up.log" 2>&1 || { tail -n 60 "$work/up.log"; check no "docker compose up"; exit 1; }
check ok "docker compose up on empty volumes, with only the domain set"

echo "==> setup mode"
if wait_healthy; then
  check ok "cairn is healthy in setup mode"
else
  check no "cairn is $(health)"
  dc logs --no-color cairn 2>&1 | tail -n 60
  exit 1
fi
logs="$(dc logs --no-color cairn 2>&1)"
grep -q "Open https://$public/setup" <<<"$logs" && check ok "the log gives the address to open" \
  || check no "the log does not give the address"
key="$(grep -oE '[0-9a-f]{64}' <<<"$logs" | tail -n 1 || true)"
[ -n "$key" ] && check ok "the log gives a setup key" || { check no "no setup key in the log"; exit 1; }
grep -q 'migrations_applied' <<<"$logs" && check no "cairn migrated before setup" \
  || check ok "nothing was migrated before setup"

set +e
dc run --rm -T -e CAIRN_DOMAIN=cairn.example.com cairn serve >"$work/placeholder.out" 2>&1
rc=$?
set -e
if [ "$rc" = 78 ] && grep -q "Set it in docker-compose.yml" "$work/placeholder.out"; then
  check ok "with the placeholder domain cairn refuses setup (exit 78) and says to set the domain"
else
  check no "with the placeholder domain: exit $rc"
  tail -n 20 "$work/placeholder.out"
fi

dc exec -T caddy sh /etc/caddy/caddy-start.sh validate >"$work/validate.out" 2>&1 \
  && check ok "caddy validate, not behind Cloudflare" \
  || { check no "caddy validate, not behind Cloudflare"; tail -n 20 "$work/validate.out"; }

echo "==> the wizard, through Caddy"
if wait_code 200 "https://$public/setup"; then
  check ok "the wizard is reachable over HTTPS with Caddy's internal certificate"
else
  check no "the wizard over HTTPS: $(code "https://$public/setup")"
  dc logs --no-color caddy 2>&1 | tail -n 40
  exit 1
fi
s="$(code "http://$public/setup")"
case "$s" in 301 | 302 | 308) check ok "plain HTTP is only redirected ($s)" ;; *) check no "plain HTTP /setup: $s" ;; esac
for p in /ui/home /xrpc/com.atproto.label.queryLabels /.well-known/did.json /metrics; do
  s="$(code "https://$public$p")"
  [ "$s" = 503 ] && check ok "$p is closed in setup mode" || check no "$p in setup mode: $s"
done
s="$(code -d "step=owner&v1=$owner" "https://$public/setup/step")"
[ "$s" = 303 ] && [ "$(psql -c "SELECT to_regclass('member') IS NULL")" = t ] \
  && check ok "a step without the key changes nothing" || check no "a step without the key: $s"
s="$(code -d "key=0000" "https://$public/setup/key")"
[ "$s" = 403 ] && check ok "a wrong key is refused" || check no "a wrong key: $s"
s="$(code -H "Origin: https://elsewhere.example" -d "key=$key" "https://$public/setup/key")"
[ "$s" = 403 ] && check ok "the key posted from another origin is refused" || check no "a cross-origin key: $s"
s="$(code -d "key=$key" "https://$public/setup/key")"
[ "$s" = 303 ] && check ok "the setup key is accepted" || { check no "the setup key: $s"; exit 1; }
for form in "step=owner&v1=$owner" "step=name&v1=cairn" "step=cloudflare&on=on" \
  "step=twin&v1=$twin" "step=prism&skip=1" "step=client&skip=1" "step=relays&on=on"; do
  s="$(code -d "$form" "https://$public/setup/step")"
  [ "$s" = 303 ] && check ok "the wizard takes ${form%%&*}" || check no "the wizard's ${form%%&*}: $s"
done
s="$(code -X POST "https://$public/setup/finish")"
[ "$s" = 200 ] && check ok "the wizard finishes" || { check no "finishing: $s"; dc logs --no-color cairn 2>&1 | tail -n 40; exit 1; }

echo "==> cairn carries on as a normal instance"
if wait_code 200 "https://$public/ui/login"; then
  check ok "the sign-in page answers through Caddy, with no restart by hand"
else
  check no "the sign-in page: $(code "https://$public/ui/login")"
  dc logs --no-color cairn 2>&1 | tail -n 60
  exit 1
fi
logs="$(dc logs --no-color cairn 2>&1)"
grep -q 'migrations_applied' <<<"$logs" && check ok "finishing migrated the database" \
  || check no "no migrations_applied in the log"
[ "$(psql -c "SELECT count(*) FROM member m JOIN role r ON r.id = m.instance_role_id WHERE m.did = '$owner' AND r.built_in = 'owner'")" = 1 ] \
  && check ok "the owner is on the roster" || check no "the owner is not on the roster"
[ "$(psql -c "SELECT count(*) FROM member")" = 1 ] && check ok "no one else is" || check no "the roster has others"
s="$(code -d "key=$key" "https://$public/setup/key")"
case "$s" in 303 | 200) check no "the setup key still works: $s" ;; *) check ok "the setup key is dead ($s)" ;; esac
s="$(code "https://$public/setup")"
[ "$s" != 200 ] && check ok "the wizard is gone ($s)" || check no "the wizard still answers"
got="$(dc exec -T cairn sh -c 'cd /var/lib/cairn/config && stat -c "%n %u %a" cairn.toml label.key kryphocron-label.key oauth.key | tr "\n" " "')"
[ "$got" = "cairn.toml 1000 600 label.key 1000 600 kryphocron-label.key 1000 600 oauth.key 1000 600 " ] \
  && check ok "the configuration and its keys are in the config volume, mode 0600" \
  || check no "the config volume holds: $got"
grep -qE "$key" <<<"$(dc exec -T cairn cat /var/lib/cairn/config/cairn.toml)" \
  && check no "the setup key is in the configuration" || check ok "the setup key is not in the configuration"

echo "==> the key directory"
got="$(dc exec -T cairn stat -c '%u %a' /var/lib/cairn/labeler-keys)"
[ "$got" = "1000 700" ] && check ok "the key volume is owned by the image's user, mode 0700" \
  || check no "the key volume is '$got'"
grep -q 'labeler_key_dir_unusable' <<<"$logs" && check no "cairn found the key directory unusable" \
  || check ok "cairn found the key directory usable"
n="$(dc exec -T cairn sh -c 'ls /var/lib/cairn/labeler-keys | grep -c "\.identity$"' || true)"
[ "${n:-0}" -ge 2 ] && check ok "cairn wrote the primary pair's files into it ($n)" \
  || check no "cairn wrote ${n:-0} identity files into the key directory"

echo "==> behind Cloudflare's proxy"
told=no
for _ in $(seq 1 20); do
  if dc logs --no-color caddy 2>&1 | grep -q "behind Cloudflare's proxy: serving Caddy's internal certificate"; then told=yes; break; fi
  sleep 2
done
[ "$told" = yes ] && check ok "Caddy took the wizard's Cloudflare answer and says which SSL mode it needs" \
  || { check no "Caddy did not reload for Cloudflare"; dc logs --no-color caddy 2>&1 | tail -n 30; }
dc exec -T caddy sh /etc/caddy/caddy-start.sh validate >"$work/validate.out" 2>&1 \
  && check ok "caddy validate, behind Cloudflare" \
  || { check no "caddy validate, behind Cloudflare"; tail -n 20 "$work/validate.out"; }
dc exec -T caddy grep -q 'trusted_proxies static 173.245.48.0/20' /srv/cairn-proxy/cloudflare.caddy \
  && check ok "Caddy trusts Cloudflare's addresses for the client address" \
  || check no "cloudflare.caddy is missing or lists no range"
s="$(code "https://$public/ui/login")"
[ "$s" = 200 ] && check ok "the site still answers over HTTPS after the reload" || check no "after the reload: $s"

echo "==> through Caddy"
s="$(code "https://$public/metrics")"
[ "$s" = 200 ] && check ok "the public host serves /metrics" || check no "the public host's /metrics: $s"
doc="$(curl_ -H "Host: $twin" http://caddy/.well-known/did.json)"
grep -q "did:web:$twin" <<<"$doc" && check ok "the twin's host serves the twin's DID document" \
  || check no "the twin's DID document: $doc"
s="$(status "$twin" /ui/login)"
[ "$s" = 404 ] && check ok "the twin's host answers 404 to the UI" || check no "the twin's /ui/login: $s"
for m in com.atproto.label.queryLabels tools.cairn.labeler.getKryphocronProfile; do
  s="$(status "$twin" "/xrpc/$m")"
  [ "$s" = 401 ] && check ok "the twin's host passes $m to cairn (401 without prism's token)" \
    || check no "the twin's $m: $s"
done

echo "==> a one-off command and a restart"
if dc run --rm -T cairn admin status >"$work/status.out" 2>&1; then
  check ok "cairn admin status runs with the configuration the wizard wrote"
else
  check no "cairn admin status failed"
  tail -n 20 "$work/status.out"
fi
dc restart cairn >/dev/null 2>&1
if wait_healthy && wait_code 200 "https://$public/ui/login"; then
  check ok "cairn is healthy again after a restart, with no wizard"
else
  check no "after a restart cairn is $(health)"
  dc logs --no-color cairn 2>&1 | tail -n 40
fi
[ "$(dc logs --no-color cairn 2>&1 | grep -c 'cairn setup:')" = 1 ] \
  && check ok "the restart printed no setup key" || check no "a setup key was printed again"
[ "$(psql -c "SELECT count(*) FROM member")" = 1 ] \
  && check ok "the restart named no one" || check no "the roster changed on a restart"

if [ "$fail" = 0 ]; then echo "==> compose case passed"; else echo "==> compose case FAILED"; exit 1; fi
