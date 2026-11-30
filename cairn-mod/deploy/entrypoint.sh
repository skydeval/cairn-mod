#!/bin/sh
# Runs `cairn migrate` before `cairn serve`, wherever `--config` is given;
# any other command runs as given.
#
# An empty database has no owner, and `cairn migrate` refuses it (exit 64)
# until one is named. When CAIRN_OWNER is set (a handle or a DID), that
# refusal is answered by running `cairn migrate --owner "$CAIRN_OWNER"`.
# On a database that already has members CAIRN_OWNER is never read.
set -e
sub=
config=
prev=
for a in "$@"; do
  if [ "$prev" = --config ]; then
    config="--config=$a"
  else
    case "$a" in
      --config=*) config="$a" ;;
      -*) ;;
      *) if [ -z "$sub" ]; then sub="$a"; fi ;;
    esac
  fi
  prev="$a"
done
migrate() {
  if [ -n "$config" ]; then cairn "$config" migrate "$@"; else cairn migrate "$@"; fi
}
if [ "$sub" = serve ]; then
  rc=0
  migrate || rc=$?
  if [ "$rc" = 64 ] && [ -n "${CAIRN_OWNER:-}" ]; then
    echo "cairn-entrypoint: naming CAIRN_OWNER ($CAIRN_OWNER) as the owner" >&2
    rc=0
    migrate --owner "$CAIRN_OWNER" || rc=$?
  fi
  if [ "$rc" != 0 ]; then exit "$rc"; fi
fi
exec cairn "$@"
