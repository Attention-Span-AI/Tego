#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Tests that guide-pdfs.sh can fail: it prints the small guides of testdata/guide-pdfs/ and must pass the good one and
# refuse each of the others for the reason it was made for. It needs Google Chrome and poppler's tools: CI's chrome-tests
# job installs what its image lacks, and a machine without them is told so in one line. Its folder stays under TMPDIR.
set -euo pipefail

for tool in "${CHROME:-google-chrome}" pdfinfo pdftotext; do
  command -v "$tool" >/dev/null 2>&1 || { echo "skip guide-pdfs_test: $tool is not present (CI supplies it)"; exit 0; }
done

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
src=$here/testdata/guide-pdfs
tmp=$(mktemp -d "${TMPDIR:-/tmp}/guide-pdfs-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
# A temporary folder whose path is too long for a socket in it, as a person's own may be.
export TMPDIR=$tmp/a-temporary-folder-whose-path-leaves-no-room-for-the-socket-that-chrome-makes-in-its-own
mkdir "$tmp/out" "$TMPDIR"
fail=0
# want STATUS TEXT ARGUMENT...: guide-pdfs.sh with these arguments ends with STATUS and says TEXT.
want() {
  local status=$1 text=$2 got=0
  shift 2
  "$here/guide-pdfs.sh" --src "$src" --out "$tmp/out" "$@" >"$tmp/said" 2>&1 || got=$?
  if [ "$got" = "$status" ] && grep -qF -- "$text" "$tmp/said"; then
    echo "ok   $*: $text"
  else
    echo "FAIL $*: exit status $got, want $status and \"$text\"; it said:" >&2
    cat "$tmp/said" >&2
    fail=1
  fi
}

want 1 "good.pdf is missing" --check good
want 0 "good: one page, every command whole" good
want 0 "good: one page, every command whole" --check good
want 1 "2 pages, not one" two-pages
want 1 "not US Letter" two-pages
want 1 "a command is not whole in the PDF: 'tool fetch" broken-command
want 1 "a command inside a sentence is broken in the PDF: 'tool show" broken-command
want 1 "the smallest allowed is 9 pt" small-text
want 2 "no such guide" absent
[ ! -e "$tmp/out/small-text.pdf" ] || { echo "FAIL a refused PDF was written" >&2; fail=1; }
cp "$tmp/out/good.pdf" "$tmp/out/small-text.pdf"
want 1 "small-text.pdf is behind its source" --check small-text
exit "$fail"
