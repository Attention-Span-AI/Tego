#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Fails when a source file lacks an SPDX header, or carries the Apache-2.0 one Tego's own files had before ADR 0184
# (a file of ours is AGPL-3.0-only; no file this check reads is an exception today). Exempt from both:
# bpf/include/vmlinux.h, bpf2go output, the site's generated files under web/, and
# internal/selftest/contract.yaml.tmpl, whose output is a contract in the user's hands.
# It also fails when git cannot list the files, or lists none: a check that read nothing would pass
# vacuously. Paths go through NUL-separated lists, so a name with a space is one file.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
tmp="$(mktemp)"
listed="$(mktemp)"
trap 'rm -f "$tmp" "$listed"' EXIT
# The tree's own files (tracked or new, minus an unstaged deletion), plus the extensionless hook.
if ! ./scripts/tree-files.sh >"$listed"; then
  echo "check-spdx: listing the tree's files failed; is this a git checkout?" >&2
  exit 2
fi
# grep's no-match status is valid; an unreadable list or failed producer is not.
filtered=0
grep -zE '\.(go|rs|c|h|sh|py|css|js|cjs|tmpl)$' "$listed" >"$tmp" || filtered=$?
if [ "$filtered" -gt 1 ]; then
  echo "check-spdx: filtering the tree's files failed" >&2
  exit 2
fi
printf '.githooks/pre-commit\0' >>"$tmp"
if [ ! -s "$tmp" ]; then
  echo "check-spdx: the file list held no source file; nothing was checked" >&2
  exit 2
fi
status=0
judged=()
while IFS= read -r -d '' f; do
  case "$f" in
    bpf/include/vmlinux.h|internal/bpf/*_bpfel.go|internal/bpf/*_bpfeb.go|internal/selftest/contract.yaml.tmpl|web/*) continue ;;
  esac
  judged+=("./$f") # with ./ in front, awk takes no name for an option or an assignment
  [ -s "$f" ] || { echo "missing SPDX header: $f"; status=1; } # awk reads no line of an empty file
done <"$tmp"
[ "${#judged[@]}" -gt 0 ] || { echo "check-spdx: every listed file was exempt; nothing was checked" >&2; exit 2; }
# One awk for all of them: two processes for each file took minutes on a loaded machine.
printf '%s\0' "${judged[@]}" | LC_ALL=C xargs -0 awk '
  function judge() { if (name != "" && !ok) { print "missing SPDX header: " substr(name, 3); bad = 1 } }
  FNR == 1 { judge(); name = FILENAME; ok = 0 }
  FNR <= 3 && /SPDX-License-Identifier/ { ok = 1 }
  FNR <= 3 && /SPDX-License-Identifier: Apache-2\.0/ {
    print "old licence header (Apache-2.0; a file of ours is AGPL-3.0-only, ADR 0184): " substr(name, 3); bad = 1
  }
  FNR == 3 { nextfile }
  END { judge(); exit bad }' || status=1
exit "$status"
