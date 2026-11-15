#!/bin/sh
# Runs `cairn migrate` before `cairn serve`, wherever `--config` is given;
# any other command runs as given.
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
if [ "$sub" = serve ]; then
  if [ -n "$config" ]; then cairn "$config" migrate; else cairn migrate; fi
fi
exec cairn "$@"
