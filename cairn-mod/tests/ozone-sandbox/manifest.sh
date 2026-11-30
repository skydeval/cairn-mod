#!/usr/bin/env bash
# Write the Ozone sandbox's manifest of the commit under test, on a git
# checkout, before the tree is copied to the host that runs the sandbox.
#
# Refuses unless `git status --porcelain --untracked-files=all` shows
# nothing but this script's two output files. Then writes, at the paths
# below (neither checked in nor ignored, so a sync of the working tree
# carries them):
#
#   cairn-mod/tests/ozone-sandbox/COMMIT    HEAD's full hash, one line
#   cairn-mod/tests/ozone-sandbox/MANIFEST  `sha256sum` lines, one for every
#                                           path `git ls-files` lists at the
#                                           repository root, and one for
#                                           COMMIT; every path relative to
#                                           the repository root
#
# and prints the manifest's own SHA-256, which pins the commit too: give it
# to `run.sh prepare <digest>` on that host.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(git -C "$here" rev-parse --show-toplevel)"
cd "$root"

commit_rel="cairn-mod/tests/ozone-sandbox/COMMIT"
manifest_rel="cairn-mod/tests/ozone-sandbox/MANIFEST"

dirty="$(git status --porcelain --untracked-files=all | grep -v -x -F -e "?? $commit_rel" -e "?? $manifest_rel" || true)"
if [ -n "$dirty" ]; then
  echo "manifest.sh: the tree is not clean; commit or remove these first:" >&2
  printf '%s\n' "$dirty" >&2
  exit 1
fi

git rev-parse --verify HEAD > "$commit_rel"
{
  git ls-files -z | xargs -0 sha256sum --
  sha256sum -- "$commit_rel"
} > "$manifest_rel.tmp"
mv "$manifest_rel.tmp" "$manifest_rel"
sha256sum -- "$manifest_rel" | cut -d' ' -f1
