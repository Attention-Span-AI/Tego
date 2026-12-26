#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# guide-pdfs.sh [--check] [--src DIR] [--out DIR] [NAME...]
#
# Prints the one-page guides, docs/pdf/src/NAME.html, as docs/pdf/NAME.pdf with the installed Google Chrome, and refuses
# a PDF that is not one US Letter page, that cuts a command, or that has text under 9 pt (guide-pdfs-check.py). With no
# NAME, every guide in the source folder. A PDF that fails a check is not written to the output folder.
#
#   --check   writes nothing: prints each guide again and fails when the PDF in the output folder says something else
#
# Chrome runs with a profile folder of its own, so it never joins a browser that is open. Its work folder stays under
# TMPDIR, and its path is in the last line, with each guide's text, for a person to read.
#
# Exit status: 0 all guides pass; 1 a guide fails a check; 2 wrong use, or a program is missing.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
src=$root/docs/pdf/src
out=$root/docs/pdf
check=0
names=()
usage() { echo "usage: guide-pdfs.sh [--check] [--src DIR] [--out DIR] [NAME...]" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --check) check=1 ;;
    --src) src=$(cd "${2:?--src needs a folder}" && pwd) || exit 2; shift ;;
    --out) out=$(cd "${2:?--out needs a folder}" && pwd) || exit 2; shift ;;
    -*) usage ;;
    *) names+=("$1") ;;
  esac
  shift
done

chrome=${CHROME:-google-chrome}
for tool in "$chrome" pdfinfo pdftotext python3; do
  command -v "$tool" >/dev/null 2>&1 || { echo "guide-pdfs: $tool is not installed" >&2; exit 2; }
done

if [ ${#names[@]} -eq 0 ]; then
  for f in "$src"/*.html; do
    [ -f "$f" ] || { echo "guide-pdfs: no guide in $src" >&2; exit 2; }
    names+=("$(basename "$f" .html)")
  done
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/guide-pdfs.XXXXXX")
# Chrome makes its lock's socket in TMPDIR and stops when the socket's path has more than 107 bytes: a short folder, which goes.
chrome_tmp=$(mktemp -d /tmp/cr.XXXXXX)
trap 'rm -rf "$chrome_tmp"' EXIT
status=0
for name in "${names[@]}"; do
  html=$src/$name.html
  pdf=$work/$name.pdf
  [ -f "$html" ] || { echo "guide-pdfs: no such guide: $html" >&2; exit 2; }
  if ! TMPDIR=$chrome_tmp timeout 120 "$chrome" --headless=new --user-data-dir="$work/profile" --no-first-run --disable-gpu \
    --disable-extensions --disable-sync --disable-background-networking --disable-component-update \
    --no-pdf-header-footer --print-to-pdf="$pdf" "file://$html" >"$work/$name.chrome.log" 2>&1 || [ ! -s "$pdf" ]; then
    echo "guide-pdfs: $name: Chrome wrote no PDF; its messages are in $work/$name.chrome.log" >&2
    status=1
    continue
  fi
  against=()
  [ "$check" = 0 ] || against=(--same-text-as "$out/$name.pdf")
  if ! python3 -I "$root/scripts/guide-pdfs-check.py" "${against[@]}" "$html" "$pdf"; then
    status=1
    continue
  fi
  [ "$check" = 1 ] || cp "$pdf" "$out/$name.pdf"
done
echo "guide-pdfs: work folder $work"
exit "$status"
