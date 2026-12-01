#!/usr/bin/env bash
# The setup wizard's import from Ozone, on a host with Docker and Docker
# Compose 2.24 or later. A real Ozone (ozone-case/compose.yml) is brought up
# in a project of its own and seeded through its API; then
# deploy/docker-compose.yml, as an operator edits it (the Ozone directory
# mounted read only, cairn on Ozone's network), builds a `stubs` image and
# starts cairn in setup mode. The wizard is driven with curl through Caddy:
# the Ozone step ticked, a path the container does not see and an
# unreachable database refused, the install found, the dry run refused
# while Ozone runs and passing once it is stopped, then the import as the
# finish. cairn then serves on the imported data, and the import's counts
# match the source.
#
# Usage: bash tests/deploy/compose-ozone-case.sh <crate folder>
#
# Nothing reaches a public service: Ozone's and cairn's networks have no
# route out, and a stand-in PLC directory answers both (cairn's through the
# wizard's `CAIRN_SETUP_DEV`, a `stubs` build's only). Both projects, their
# volumes and the image are removed at the end.
set -euo pipefail

crate="$(cd "$1" && pwd)"
here="$crate/tests/deploy/ozone-case"
project="cairn-ozone-case"
src="cairn-ozone-case-src"
net="${project}_cairn"
curl_image="curlimages/curl:8.10.1"
ozone_image="ghcr.io/bluesky-social/ozone@sha256:4d88c2f12c0e48125411d1647c30a19a4211f89ee0e44f102cabb990829b3fc4"
work="$(mktemp -d)"
fail=0

# The Ozone install, laid out as an operator's: compose file, env file.
mkdir -p "$work/ozone/seed" "$work/config/proxy" "$work/curl"
cp "$here/compose.yml" "$here/ozone.env" "$work/ozone/"
cp "$here/lib.mjs" "$here/mock.mjs" "$here/seed.mjs" "$work/ozone/seed/"
chmod -R a+rX "$work"
chmod 0777 "$work/curl"

oz() { docker compose -p "$src" -f "$work/ozone/compose.yml" "$@"; }
dc() {
  docker compose -p "$project" -f "$crate/deploy/docker-compose.yml" -f "$work/override.yml" "$@"
}

cleanup() {
  dc down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
  oz --profile seed down -v --remove-orphans >/dev/null 2>&1 || true
  docker run --rm -v "$work:/w" alpine:3 rm -rf /w/config /w/curl >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

check() {
  if [ "$1" = ok ]; then echo "PASS: $2"; else echo "FAIL: $2"; fail=1; fi
}

# cairn's domain is Ozone's host: its service DID is a did:web.
public=ozone.cairn-import.example
owner=did:plc:adminaaaaaaaaaaaaaaaaaaa
prism=did:web:prism.cairn-import.example
cat >"$work/override.yml" <<EOF
services:
  cairn:
    build:
      args:
        CAIRN_FEATURES: stubs
    environment:
      CAIRN_DOMAIN: $public
      CAIRN_SETUP_DEV: |
        stub_origins = ["http://127.0.0.1:2582"]
        plc_url = "http://127.0.0.1:2582"
    volumes:
      - $work/config:/etc/cairn:ro
      # The line an operator uncomments.
      - $work/ozone:/import/ozone:ro
    networks: [cairn, ozone]
  # The stand-in PLC directory on cairn's loopback.
  stub:
    image: $ozone_image
    # Beside the image's node modules, as Ozone's own mock runs.
    entrypoint: ["node", "/usr/src/ozone/seed/mock.mjs"]
    volumes: ["$work/ozone/seed:/usr/src/ozone/seed:ro"]
    network_mode: "service:cairn"
    depends_on: [cairn]
  caddy:
    ports: !reset []
    environment:
      CAIRN_DOMAIN: $public
    volumes:
      - $work/config/proxy:/etc/cairn-proxy:ro
networks:
  cairn:
    internal: true
  ozone:
    name: cairn-ozone-case-ozone
    external: true
EOF

ozone_sql() { oz exec -T ozone-pg psql -qAt -U ozone -d ozone -c "$1"; }
psql() { dc exec -T postgres psql -v ON_ERROR_STOP=1 -qAt -U cairn -d cairn -c "$1" 2>&1 || true; }
curl_() {
  docker run --rm --network "$net" -v "$work/curl:/c" "$curl_image" -sk --max-time 30 \
    --connect-to "$public:443:caddy:443" -b /c/jar -c /c/jar "$@" || true
}
code() { curl_ -o /dev/null -w '%{http_code}' "$@"; }
page() { curl_ "https://$public/setup?step=$1"; }
step() { code "$@" "https://$public/setup/step"; }
wait_page() {
  # wait_page <text>...: until the review page shows one of the texts.
  local body
  for _ in $(seq 1 80); do
    body="$(page 10)"
    for t in "$@"; do
      if grep -q "$t" <<<"$body"; then printf '%s' "$body" >"$work/page.html"; return 0; fi
    done
    sleep 5
  done
  printf '%s' "$body" >"$work/page.html"
  return 1
}

echo "==> a real Ozone, seeded"
oz up -d ozone-pg mock ozone >"$work/oz.log" 2>&1 || { tail -n 40 "$work/oz.log"; exit 1; }
for _ in $(seq 1 60); do
  [ "$(ozone_sql 'select count(*) from signing_key' 2>/dev/null || true)" = 1 ] && break
  sleep 2
done
oz up -d daemon >/dev/null 2>&1
oz --profile seed run --rm seed >"$work/seed.log" 2>&1 || true
tail -n 15 "$work/seed.log"
labels="$(ozone_sql 'select count(*) from label')"
events="$(ozone_sql 'select count(*) from moderation_event')"
[ "${labels:-0}" -gt 0 ] && [ "${events:-0}" -gt 0 ] \
  && check ok "Ozone is seeded ($labels labels, $events events)" || { check no "the seed: $labels labels, $events events"; exit 1; }

echo "==> cairn in setup mode beside it"
dc up -d --build --quiet-pull >"$work/up.log" 2>&1 || { tail -n 60 "$work/up.log"; check no "docker compose up"; exit 1; }
key=""
for _ in $(seq 1 100); do
  key="$(dc logs --no-color cairn 2>&1 | grep -oE '[0-9a-f]{64}' | tail -n 1 || true)"
  [ -n "$key" ] && break
  sleep 3
done
[ -n "$key" ] && check ok "cairn printed a setup key" || { check no "no setup key"; dc logs --no-color cairn | tail -n 40; exit 1; }
for _ in $(seq 1 40); do [ "$(code "https://$public/setup")" = 200 ] && break; sleep 3; done
if dc exec -T cairn bash -c 'exec 3<>/dev/tcp/127.0.0.1/2582' 2>/dev/null; then
  check ok "the stand-in PLC directory answers on cairn's loopback"
else
  check no "the stand-in PLC directory is not on cairn's loopback"
  dc ps -a
  dc logs --no-color stub 2>&1 | tail -n 20
fi
[ "$(code -d "key=$key" "https://$public/setup/key")" = 303 ] && check ok "the key is taken" || { check no "the key"; exit 1; }

echo "==> the Ozone steps"
grep -q "Moving from Ozone" <<<"$(page 0)" && check ok "the first step asks about Ozone" || check no "no Ozone step"
[ "$(step -d "step=ozone&on=on")" = 303 ] && check ok "the Ozone box is ticked" || check no "ticking the box"
body="$(curl_ --data-urlencode step=source --data-urlencode v1=/srv/ozone "https://$public/setup/step")"
grep -q "/srv/ozone:/import/ozone:ro" <<<"$body" && check ok "a path the container does not see names the compose line" \
  || check no "an unseen path: $(grep -o 'banner error[^<]*<' <<<"$body" | head -n 1)"
body="$(curl_ --data-urlencode step=source --data-urlencode v1=/import/ozone \
  --data-urlencode v2=postgresql://ozone:ozone@no-such-db:5432/ozone "https://$public/setup/step")"
grep -q "could not" <<<"$body" && check ok "an unreachable database is refused in plain words" \
  || check no "an unreachable database: $(grep -o 'banner error[^<]*<' <<<"$body" | head -n 1)"
rewrites="$(printf '%s\n' http://plc-mock:2582=https://plc.directory \
  http://appview-mock:2582=https://appview.cairn-import.example \
  http://pds-mock:2582=https://pds.cairn-import.example)"
s="$(code --data-urlencode step=source --data-urlencode v1=/import/ozone \
  --data-urlencode "v3=$rewrites" "https://$public/setup/step")"
found="$(page 2)"
[ "$s" = 303 ] && grep -q "did:web:ozone.cairn-import.example" <<<"$found" && grep -q "Ozone version" <<<"$found" \
  && check ok "the install is found: its DID, database and version shown" || check no "finding the install: $s"
for form in "step=found" "step=owner&v1=$owner" "step=cloudflare&on=on" "step=twin&skip=1" "step=prism&v1=$prism"; do
  s="$(step -d "$form")"
  [ "$s" = 303 ] && check ok "the wizard takes ${form%%&*}" || check no "the wizard's ${form%%&*}: $s"
done
grep -q "not asked" <<<"$(page 10)" && check ok "the review names the skipped steps" || check no "no skipped steps on the review"

echo "==> the dry run"
code -X POST "https://$public/setup/check" >/dev/null
if wait_page "ImportSource" "dry run refused"; then
  grep -q "refused" "$work/page.html" && check ok "with Ozone running the dry run refuses, as the importer words it" \
    || check no "the dry run passed while Ozone ran"
else
  check no "the dry run never ended"
fi
oz stop ozone daemon >/dev/null 2>&1
code -X POST "https://$public/setup/check" >/dev/null
if wait_page "Import and finish" "dry run refused"; then
  grep -q "Import and finish" "$work/page.html" && grep -q "would write" "$work/page.html" \
    && check ok "with Ozone stopped the dry run passes and its report is shown" \
    || { check no "the dry run refused with Ozone stopped"; grep -A3 'class="report"' "$work/page.html" | head -n 20; }
else
  check no "the dry run never ended"
fi
[ "$(psql "SELECT to_regclass('member') IS NULL")" = t ] && check ok "the dry run wrote nothing" || check no "the dry run wrote"

echo "==> the import"
code -X POST "https://$public/setup/finish" >/dev/null
if wait_page "Done"; then
  grep -q "committed: import run" "$work/page.html" && check ok "the import committed and its report is shown" \
    || check no "the done page has no commit line"
else
  check no "the import never finished"
  grep -A10 'class="report"' "$work/page.html" | head -n 30
  dc logs --no-color cairn 2>&1 | tail -n 30
fi
for _ in $(seq 1 40); do [ "$(code "https://$public/ui/login")" = 200 ] && break; sleep 3; done
[ "$(code "https://$public/ui/login")" = 200 ] && check ok "cairn serves on the imported data, with no restart by hand" \
  || { check no "cairn does not serve"; dc logs --no-color cairn 2>&1 | tail -n 40; }
written="$(psql "SELECT (counts->'label'->>'written') FROM import_run WHERE report_sha256 IS NOT NULL")"
read_="$(psql "SELECT (counts->'label'->>'read') FROM import_run WHERE report_sha256 IS NOT NULL")"
[ "$read_" = "$labels" ] && check ok "the import read every label ($read_ of $labels; wrote $written)" \
  || check no "labels read $read_, the source has $labels"
[ "$(psql "SELECT count(*) FROM member m JOIN role r ON r.id = m.instance_role_id WHERE m.did = '$owner' AND r.built_in = 'owner'")" = 1 ] \
  && check ok "the wizard's owner is the owner" || check no "the owner is not on the roster"
echo "  members: $(psql 'SELECT count(*) FROM member'), items: $(psql 'SELECT count(*) FROM import_item')"
dc exec -T cairn test -s /var/lib/cairn/config/cairn.toml && check ok "the imported configuration is in place" \
  || check no "no cairn.toml"
grep -q "did:web:ozone.cairn-import.example" <<<"$(dc exec -T cairn cat /var/lib/cairn/config/cairn.toml)" \
  && check ok "the configuration keeps Ozone's service DID" || check no "the service DID is not Ozone's"

if [ "$fail" = 0 ]; then echo "==> compose Ozone case passed"; else echo "==> compose Ozone case FAILED"; exit 1; fi
