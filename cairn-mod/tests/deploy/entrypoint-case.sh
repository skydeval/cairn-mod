#!/usr/bin/env bash
# The image entrypoint's case, on a host with Docker: the image builds from
# the crate folder, its entrypoint is mode 0755, on an empty database with no
# CAIRN_OWNER `serve` exits 64 and never serves, and against a database that
# holds a migration the image does not embed, `serve` exits 70 with sqlx's
# VersionMissing line in every argument order and never serves; without that
# row it serves; any other command runs as given.
#
# Usage: bash tests/deploy/entrypoint-case.sh <crate folder>
# Everything it starts is removed at the end. It never touches another
# container or network.
set -euo pipefail

crate="$(cd "$1" && pwd)"
tag="cairn-entrypoint-case"
net="cairn-entrypoint-case-net"
pg="cairn-entrypoint-case-pg"
work="$(mktemp -d)"
uid="$(id -u)"
fail=0

cleanup() {
  docker rm -f "$pg" cairn-entrypoint-case-run >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

check() {
  if [ "$1" = ok ]; then echo "PASS: $2"; else echo "FAIL: $2"; fail=1; fi
}

echo "==> sh -n"
if sh -n "$crate/deploy/entrypoint.sh"; then check ok "sh -n entrypoint.sh"; else check no "sh -n entrypoint.sh"; fi

echo "==> docker build"
docker build -q -f "$crate/deploy/Dockerfile" -t "$tag" "$crate" >/dev/null
check ok "the image builds from the crate folder"
mode="$(docker run --rm --entrypoint stat "$tag" -c %a /usr/local/bin/cairn-entrypoint)"
[ "$mode" = 755 ] && check ok "the entrypoint is mode 0755" || check no "the entrypoint is mode $mode"

docker network create --internal "$net" >/dev/null
docker run -d --name "$pg" --network "$net" -e POSTGRES_USER=cairn -e POSTGRES_PASSWORD=cairn \
  -e POSTGRES_DB=cairn postgres:16-alpine >/dev/null
for _ in $(seq 1 60); do
  if docker exec "$pg" pg_isready -h 127.0.0.1 -U cairn -d cairn >/dev/null 2>&1; then break; fi
  sleep 1
done
psql() { docker exec -i "$pg" psql -v ON_ERROR_STOP=1 -qAt -U cairn -d cairn "$@"; }

# The configuration and its key files, owned by the user the container
# runs as, mode 0600.
mkdir -p "$work/etc"
cat >"$work/etc/cairn.toml" <<'EOF'
[service]
did = "did:web:mod.example"
public_url = "https://mod.example"
signing_key_path = "/etc/cairn/label.key"
[kryphocron_labeler]
did = "did:web:labels-kryphocron.mod.example"
public_url = "https://labels-kryphocron.mod.example"
signing_key_path = "/etc/cairn/kryphocron-label.key"
[prism]
did = "did:web:prism.example"
[ui]
oauth_key_path = "/etc/cairn/oauth.key"
EOF
for k in label kryphocron-label oauth; do
  od -An -tx1 -N32 /dev/urandom | tr -d ' \n' >"$work/etc/$k.key"
  chmod 0600 "$work/etc/$k.key"
done
chmod 0644 "$work/etc/cairn.toml"
chmod 0755 "$work/etc"

run() {
  # run <name suffix> <args...>: foreground, at most 90 s; prints the exit
  # code on the last line of $work/out.
  docker rm -f cairn-entrypoint-case-run >/dev/null 2>&1 || true
  set +e
  timeout 90 docker run --name cairn-entrypoint-case-run --network "$net" --user "$uid" \
    -e CAIRN_DATABASE_URL="postgres://cairn:cairn@$pg:5432/cairn" \
    -v "$work/etc:/etc/cairn:ro" "$tag" "$@" >"$work/out" 2>&1
  rc=$?
  set -e
  docker rm -f cairn-entrypoint-case-run >/dev/null 2>&1 || true
  echo "$rc"
}

echo "==> an empty database"
rc="$(run serve --listen 0.0.0.0:8080)"
if [ "$rc" = 64 ] && grep -q "no members yet" "$work/out" && ! grep -q 'serving' "$work/out"; then
  check ok "an empty database without CAIRN_OWNER: serve exits 64 and never serves"
else
  check no "an empty database without CAIRN_OWNER: serve exited $rc"
  cat "$work/out"
fi

echo "==> migrate"
rc="$(run --config /etc/cairn/cairn.toml migrate --owner did:web:owner.example)"
[ "$rc" = 0 ] && check ok "migrate through the entrypoint" || { check no "migrate exited $rc"; cat "$work/out"; }

psql -c "INSERT INTO _sqlx_migrations (version, description, installed_on, success, checksum, execution_time)
         VALUES (99999999999999, 'a migration this image does not embed', now(), true, '\\x00', 0)"

orders=(
  "serve --listen 0.0.0.0:8080"
  "--config /etc/cairn/cairn.toml serve --listen 0.0.0.0:8080"
  "serve --config=/etc/cairn/cairn.toml --listen 0.0.0.0:8080"
)
for o in "${orders[@]}"; do
  # shellcheck disable=SC2086
  rc="$(run $o)"
  if [ "$rc" = 70 ] && grep -q "previously applied but is missing" "$work/out" \
     && ! grep -q '"serving"\|event=serving\|serving' "$work/out"; then
    check ok "a database ahead of the image: '$o' exits 70 with VersionMissing"
  else
    check no "a database ahead of the image: '$o' exited $rc"
    cat "$work/out"
  fi
done
rc="$(run admin --help)"
if [ "$rc" = 0 ] && grep -q "Usage" "$work/out"; then
  check ok "admin --help runs as given (exit 0, no migrate)"
else
  check no "admin --help exited $rc"
  cat "$work/out"
fi

psql -c "DELETE FROM _sqlx_migrations WHERE version = 99999999999999"
for o in "${orders[@]}"; do
  docker rm -f cairn-entrypoint-case-run >/dev/null 2>&1 || true
  # shellcheck disable=SC2086
  docker run -d --name cairn-entrypoint-case-run --network "$net" --user "$uid" \
    -e CAIRN_DATABASE_URL="postgres://cairn:cairn@$pg:5432/cairn" \
    -v "$work/etc:/etc/cairn:ro" "$tag" $o >/dev/null
  served=no
  for _ in $(seq 1 60); do
    if docker logs cairn-entrypoint-case-run 2>&1 | grep -q 'serving'; then served=yes; break; fi
    if [ "$(docker inspect -f '{{.State.Running}}' cairn-entrypoint-case-run)" != true ]; then break; fi
    sleep 1
  done
  if [ "$served" = yes ]; then
    check ok "a migrated database: '$o' serves"
  else
    check no "a migrated database: '$o' did not serve"
    docker logs cairn-entrypoint-case-run 2>&1 | tail -n 30
  fi
  docker rm -f cairn-entrypoint-case-run >/dev/null 2>&1 || true
done

docker image rm "$tag" >/dev/null 2>&1 || true
if [ "$fail" = 0 ]; then echo "==> entrypoint case passed"; else echo "==> entrypoint case FAILED"; exit 1; fi
