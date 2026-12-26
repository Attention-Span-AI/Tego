#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# chrome-tests.sh — the browser tests (-tags chrome): every Test function of a file that says `//go:build chrome`, in the
# packages those files are in, each test driving a headless google-chrome ($TEGO_CHROME) over the DevTools pipe. Nothing
# else compiles them: no other step of the gate ran them (B22). Shared by scripts/precommit.sh and CI's chrome-tests job.
#
# Chosen by name, not by running each package whole: the untagged tests of the same packages run in the unit step, and
# chrome's tests are the ones that cost minutes. Why the whole suite took an hour: 142 tests, run one after another with
# one Chrome each, and eleven of them (the `matrix` list below) are matrices of every page at every width, theme and
# script setting, 100 to 423 s each; measured on 2026-11-22 (one run, a box with a load of 3): 51 minutes in all, 39.5
# of them in those eleven (2368 s), 12 in the other 131 (730 s). Without --full the eleven are left out, which leaves
# the gate about 12 minutes (one job, beside the integration tests); --full runs everything. The three operator tools in
# `operator` skip unless a person sets the variable that points them at a ledger or a gallery, and are left out by name.
# Held to an empty skip list by scripts/skipgate.sh (a skip is no pass), and a run that finds no test or no browser fails.
# One package at a time (-p 1), and internal/control/web's tests in two processes (tools/testshard), each with one Chrome at a time:
# two run at once, never more (a run that held several once held 214 renderers and 18 GB).
#
# A failed run leaves what scripts/keep-test-capture.sh keeps under $TEGO_TEST_CAPTURE (bin/test-capture), named
# "chrome": each failed test's whole output, the tests a hung binary was running, a timing table, the slowest tests and
# the stream (docs/testing/when-a-test-fails.md), and a copy of the folder TEGO_CHROME_SHOTS names when the caller set it:
# this script never sets it, so the tests save pictures only where the caller asked. A failed run ends with that
# script's line on standard error saying where.
#
# The tests' TMPDIR is a new folder of this run in TEGO_TEST_TMPDIR (TMPDIR's value), and a run that passed and left something in it
# fails with its name, as in gated-test.sh: a killed Chrome leaves its lock's folder in TMPDIR unless the test gives it one of its own.
#
# Usage: scripts/chrome-tests.sh [--full]
# Environment: GO (go), TEGO_CHROME (google-chrome), TEGO_CHROME_TIMEOUT (go test's alarm for the whole run, 45m, 100m with --full whose
#   measured time is 51 minutes: a hang guard, never a per-test bound), TEGO_CHROME_SHOTS (the caller's folder of pictures), TEGO_TEST_CAPTURE, TEGO_TESTCAP.
# Exit: 0 when every selected test passed; 1 when one failed, skipped, or none could run; 2 on a usage error.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
full=0
case "${1:-}" in
'') ;;
--full) full=1 ;;
*) echo "usage: scripts/chrome-tests.sh [--full]" >&2; exit 2 ;;
esac
GO="${GO:-go}"
matrix='TestInteriorsDisclosuresAndNoScriptInChrome|TestA1NativeRecoveryInChrome|TestFinishPackageNativeInChrome|TestFinishZoomAndSpacingInChrome|TestBuilderMatrixInChrome|TestInteriorsMatrixInChrome|TestA1PagesMatrixInChrome|TestPagePackageMatrixInChrome|TestTourNoScriptMatrixInChrome|TestFinishSupplementalMatrixInChrome|TestTourMatrixInChrome'
operator='TestFinishOwnerGalleryInChrome|TestLogsShotsInChrome|TestLiveShotsInChrome'
chrome="${TEGO_CHROME:-google-chrome}"
command -v "$chrome" >/dev/null || { echo "chrome-tests: no $chrome on PATH (TEGO_CHROME names another): the browser tests cannot run" >&2; exit 1; }
# The design's layout bounds (ADR 0123) were measured in Noto Sans and the tests assert them only where the page was painted in it; a failure of a width or line-count assertion
# should be read next to the font the page resolved to.
command -v fc-match >/dev/null && echo "chrome-tests: system-ui resolves to: $(fc-match system-ui)"
files="$(./scripts/tree-files.sh | tr '\0' '\n' | grep '_test\.go$' | xargs -r grep -l '^//go:build chrome$')"
[ -n "$files" ] || { echo "chrome-tests: no test file says //go:build chrome: a run that finds no test would pass over nothing" >&2; exit 1; }
# shellcheck disable=SC2086 # file names without spaces
dirs="$(dirname $files | sort -u | sed 's#^#./#')"
# shellcheck disable=SC2086
names="$(grep -h '^func Test' $files | sed -E 's/^func (Test[A-Za-z0-9_]*)\(.*/\1/' | sort -u | paste -sd'|')"
skip=$operator
[ "$full" = 1 ] || skip="$skip|$matrix"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/tego-chrome-tests.XXXXXX")"
own="$(mktemp -d "${TEGO_TEST_TMPDIR:-${TMPDIR:-/tmp}}/gXXXX")" || exit 1
trap 'rm -rf "$tmp" "$own"' EXIT
printf '# no skip is allowed in the browser tests\n' >"$tmp/skips.txt"
CGO_ENABLED=0 "$GO" build -o "$tmp/testshard" ./tools/testshard || exit 1
echo 'internal/control/web 2 # 1653 s in one process' >"$tmp/shards.txt"
start=(-exec "$tmp/testshard -tmp $own -table $tmp/shards.txt")
st=0
# shellcheck disable=SC2086 # the packages are words
"$GO" test -count=1 -p 1 -json "${start[@]}" -timeout "${TEGO_CHROME_TIMEOUT:-$([ "$full" = 1 ] && echo 100m || echo 45m)}" -tags chrome -run "^($names)\$" -skip "^($skip)\$" $dirs >"$tmp/out.json" || st=1
./scripts/skipgate.sh "$tmp/skips.txt" "$tmp/out.json" || st=1
./scripts/keep-test-capture.sh chrome "$st" "$tmp/out.json" "${TEGO_CHROME_SHOTS:-}"
left="$(ls -A --ignore='tego-kept-*' "$own")" # why: scripts/gated-test.sh
if [ "$st" = 0 ] && [ -n "$left" ]; then
	echo "chrome-tests: the tests passed and left this in their temporary folder (remove it in the test that makes it):" >&2
	head -20 <<<"$left" | sed 's/^/  /' >&2
	st=1
fi
exit "$st"
