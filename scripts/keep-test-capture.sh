#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# keep-test-capture.sh — keeps what a finished `go test -json` run would otherwise lose: every failed test's whole
# output, the names of the tests a killed or timed-out test binary was running, a per-test timing table and the
# slowest tests and packages, all read from the run's stream by tools/testcap (docs/testing/when-a-test-fails.md).
#
# Where: ROOT/NAME/<utc stamp>-<pid>/ for a run that failed (the derived files, the stream gzipped as stream.json.gz,
# and a shots/ folder when the caller names one, for the browser tests' pictures), the newest TEGO_TEST_CAPTURE_KEEP
# (20) of them; ROOT/NAME/latest/ for one that passed (timing.tsv and slowest.txt only, replaced by each pass). ROOT is
# TEGO_TEST_CAPTURE, else bin/test-capture of this checkout (bin/ is git-ignored). Only folders of that shape directly
# inside ROOT/NAME are ever removed. A failed run's line "keep-test-capture: kept in DIR" goes to standard error.
#
# It decides nothing and no caller reads its status (each runs it last and exits with its own): whatever goes wrong
# here (no tool, a tool that fails or runs past TEGO_TESTCAP_TIMEOUT seconds, 120, no stream, a full disk) is said on
# standard error and the exit status is 0. The one status it returns is 2, for a call that is wrong (a name that is
# not a folder name, fewer than three arguments): a wiring mistake, which scripts/keep-test-capture_test.sh holds
# visible. The tool is $TEGO_TESTCAP when set, else built from ./tools/testcap with $GO.
#
# Usage: scripts/keep-test-capture.sh NAME STATUS STREAM [SHOTS-DIR]
#   NAME is the step (a folder name: letters, digits, dot, dash, underscore), STATUS the step's own exit status, STREAM
#   the `go test -json` file, SHOTS-DIR a folder of pictures the caller's tests wrote (copied into a failed run's folder).
set -uo pipefail
[ $# -ge 3 ] || { echo "usage: scripts/keep-test-capture.sh NAME STATUS STREAM [SHOTS-DIR]" >&2; exit 2; }
name=$1 status=$2 stream=$3 shots=${4:-}
case $name in '' | *[!A-Za-z0-9._-]* | . | ..) echo "keep-test-capture: a step name is letters, digits, dot, dash and underscore: $name" >&2; exit 2 ;; esac
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 0
root=${TEGO_TEST_CAPTURE:-$PWD/bin/test-capture}
keep=${TEGO_TEST_CAPTURE_KEEP:-20}
limit=${TEGO_TESTCAP_TIMEOUT:-120}
warn() { echo "keep-test-capture: $*" >&2; }

# drop FOLDER: removes FOLDER when it is a real folder (no link) named latest or like a run's stamp, directly inside
# ROOT/NAME; anything else is left and refused.
drop() {
	local base=${1##*/}
	[ -d "$1" ] && [ ! -L "$1" ] && [ "${1%/*}" = "$root/$name" ] || return 1
	[[ $base == latest || $base =~ ^[0-9]{8}T[0-9]{6}Z-[0-9]+$ ]] || return 1
	rm -rf -- "$1"
}

# prune: leaves the newest $keep run folders of ROOT/NAME.
prune() {
	local old=() e
	while IFS= read -r e; do old+=("$e"); done < <(find "$root/$name" -mindepth 1 -maxdepth 1 -type d -name '[0-9]*Z-[0-9]*' -printf '%f\n' | sort -r)
	for e in "${old[@]:$keep}"; do drop "$root/$name/$e" || warn "left $root/$name/$e: not a run folder"; done
}

[ -s "$stream" ] || { warn "no stream to read at $stream: nothing kept"; exit 0; }
work="$(mktemp -d "${TMPDIR:-/tmp}/tego-capture.XXXXXX")" || { warn "no scratch folder: nothing kept"; exit 0; }
trap 'rm -rf "$work"' EXIT
tool=${TEGO_TESTCAP:-}
if [ -z "$tool" ]; then
	"${GO:-go}" build -o "$work/testcap" ./tools/testcap >"$work/build.log" 2>&1 || { warn "tools/testcap does not build: nothing kept ($(head -n 1 "$work/build.log"))"; exit 0; }
	tool=$work/testcap
fi
derived=1
st=0
timeout "$limit" "$tool" -dir "$work/cap" <"$stream" || st=$?
case $st in
0) ;;
124) warn "nothing kept, the tool ran out of time (${limit} s)"; derived=0 ;;
*) warn "$tool failed (status $st): what it wrote is kept as it is" ;;
esac
[ -d "$work/cap" ] || derived=0

if [ "$status" = 0 ]; then
	[ "$derived" = 1 ] || exit 0
	dest=$root/$name/latest
	mkdir -p "$root/$name" || { warn "cannot write $dest"; exit 0; }
	[ ! -e "$dest" ] && [ ! -L "$dest" ] || drop "$dest" || { warn "left $dest: not a folder of this script's"; exit 0; }
	if ! { mkdir -p "$dest" && cp -- "$work/cap/timing.tsv" "$work/cap/slowest.txt" "$dest/" 2>/dev/null; }; then warn "cannot write $dest"; fi
	exit 0
fi
dest=$root/$name/$(date -u +%Y%m%dT%H%M%SZ)-$$
mkdir -p "$dest" || { warn "cannot write $dest"; exit 0; }
if [ "$derived" = 1 ]; then cp -R -- "$work/cap/." "$dest/" || warn "cannot copy the derived files to $dest"; fi
if command -v gzip >/dev/null; then gzip -c -- "$stream" >"$dest/stream.json.gz" || warn "cannot keep the stream in $dest"; else cp -- "$stream" "$dest/stream.json" || warn "cannot keep the stream in $dest"; fi
if [ -n "$shots" ] && [ -d "$shots" ]; then cp -R -- "$shots" "$dest/shots" || warn "cannot copy the pictures to $dest"; fi
prune
warn "kept in $dest"
exit 0
