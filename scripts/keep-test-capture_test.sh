#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Tests what keeps a failed test run's output and every run's timing (scripts/keep-test-capture.sh) and the two scripts
# that call it (gated-test.sh and chrome-tests.sh), with stand-ins for go, the capture tool, the systemd manager and
# the browser: a failed run leaves a folder of its own (the stream, what the tool derived, the pictures), a passed run
# only the two small files of "latest", a broken tool or a missing stream changes no status, and the text each script
# prints is, byte for byte, what skipgate.sh prints over the same stream (the only new line is on standard error and
# only after a failure). The tool itself is tested in tools/testcap.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/tego-capture-test.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT INT TERM
fail=0
check() { # check NAME COMMAND...
	local name=$1
	shift
	if "$@"; then echo "ok   $name"; else echo "FAIL $name" >&2; fail=1; fi
}

# A small tree: the scripts under test, the ones they call, a module file for skipgate.sh and one test file for the
# browser selection.
tree=$tmp/tree
mkdir -p "$tree/scripts" "$tree/test" "$tree/web"
cp "$here/gated-test.sh" "$here/chrome-tests.sh" "$here/keep-test-capture.sh" "$here/skipgate.sh" "$here/tree-files.sh" "$tree/scripts/"
# The systemd manager is in-user-manager.sh's own test.
printf '#!/bin/sh\nexec "$@"\n' >"$tree/scripts/in-user-manager.sh"
chmod +x "$tree/scripts/in-user-manager.sh"
printf 'module example.test/m\n\ngo 1.21\n' >"$tree/go.mod"
printf '# no skips\n' >"$tree/test/unit-skips.txt"
printf '//go:build chrome\n\npackage web\n\nfunc TestPage() {}\n' >"$tree/web/page_test.go"
git -C "$tree" init -q
git -C "$tree" add -A

# The stand-in go: `go test ...` notes the folder for pictures and the arguments it saw, writes a picture there when it
# was given one, prints the stream in $STUB_STREAM and exits with $STUB_RC; anything else is refused.
cat >"$tmp/go" <<'GOEOF'
#!/bin/bash
# `go build -o OUT ./tools/testcap` writes the stand-in tool to OUT, or fails when STUB_BUILD_FAIL is set. gated-test.sh also
# builds ./tools/testshard, which only a real go test starts.
if [ "$1" = build ] && [ "$4" = ./tools/testshard ]; then exit 0; fi
if [ "$1" = build ]; then
	[ -z "${STUB_BUILD_FAIL:-}" ] || { echo "stand-in go: tools/testcap: cannot build" >&2; exit 1; }
	[ "$2" = -o ] && [ "$4" = ./tools/testcap ] || { echo "stand-in go: unexpected $*" >&2; exit 9; }
	cp "$STUB_TOOL" "$3"
	exit 0
fi
[ "$1" = test ] || { echo "stand-in go: unexpected $*" >&2; exit 9; }
echo "shots=${TEGO_CHROME_SHOTS-unset} args=$*" >"$STUB_NOTE"
[ -z "${TEGO_CHROME_SHOTS:-}" ] || echo picture >"$TEGO_CHROME_SHOTS/page.png"
# The tests' own folder is the one tools/testshard is told to give them, in the folder TEGO_TEST_TMPDIR names.
own="$*"
own=${own#*"/testshard -tmp "}
own=${own%% *}
[ -d "$own" ] && [ "${own%/g????}" = "${TEGO_TEST_TMPDIR:-${TMPDIR:-/tmp}}" ] || { echo "stand-in go: the tests' folder is '$own'" >&2; exit 9; }
[ -z "${STUB_LEAVES:-}" ] || mkdir "$own/$STUB_LEAVES"
cat "$STUB_STREAM"
exit "${STUB_RC:-0}"
GOEOF
chmod +x "$tmp/go"

# The stand-in tool: keeps its arguments and what it read, and writes files like the real one's.
cat >"$tmp/tool" <<'TOOLEOF'
#!/bin/bash
dir="" args="$*"
while [ $# -gt 0 ]; do [ "$1" = -dir ] && dir=$2; shift; done
[ -z "${STUB_TOOL_RC:-}" ] || { echo "stand-in tool: cannot read" >&2; exit "$STUB_TOOL_RC"; }
[ -z "${STUB_TOOL_SLEEP:-}" ] || sleep "$STUB_TOOL_SLEEP"
mkdir -p "$dir/failures"
cat >"$dir/stream.seen"
echo "$args" >"$dir/args.seen"
echo "timing" >"$dir/timing.tsv"
echo "slowest" >"$dir/slowest.txt"
echo "fail" >"$dir/failures/INDEX.txt"
TOOLEOF
chmod +x "$tmp/tool"

pass_stream=$tmp/pass.json
fail_stream=$tmp/fail.json
cat >"$pass_stream" <<'STREAMEOF'
{"Action":"run","Package":"example.test/m/web","Test":"TestPage"}
{"Action":"pass","Package":"example.test/m/web","Test":"TestPage","Elapsed":0.1}
{"Action":"output","Package":"example.test/m/web","Output":"ok  \texample.test/m/web\t0.1s\n"}
{"Action":"pass","Package":"example.test/m/web","Elapsed":0.1}
STREAMEOF
cat >"$fail_stream" <<'STREAMEOF'
{"Action":"run","Package":"example.test/m/web","Test":"TestPage"}
{"Action":"output","Package":"example.test/m/web","Test":"TestPage","Output":"    page_test.go:1: the page is wrong\n"}
{"Action":"fail","Package":"example.test/m/web","Test":"TestPage","Elapsed":0.2}
{"Action":"output","Package":"example.test/m/web","Output":"FAIL\texample.test/m/web\t0.2s\n"}
{"Action":"fail","Package":"example.test/m/web","Elapsed":0.2}
STREAMEOF

unset TEGO_CHROME_SHOTS
export TEGO_TESTCAP="$tmp/tool" GO="$tmp/go" STUB_NOTE="$tmp/note" STUB_TOOL="$tmp/tool"
# These four are called through check.
# shellcheck disable=SC2329
only_two() { [ "$(find "$1" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort | tr '\n' ' ')" = "slowest.txt timing.tsv " ]; }
# shellcheck disable=SC2329
dirs_in() { [ "$(find "$1" -mindepth 1 -maxdepth 1 -type d | wc -l)" = "$2" ]; }
# shellcheck disable=SC2329
same_gz() { [ "$(gzip -dc "$1" | cmp - "$2" && echo same)" = same ]; }
# shellcheck disable=SC2329
is() { [ "$(cat "$1")" = "$2" ]; }
status_of() { # status_of VAR COMMAND...: runs the command with its output in $tmp/out and $tmp/err; sets VAR to its status
	local var=$1 got=0
	shift
	"$@" >"$tmp/out" 2>"$tmp/err" || got=$?
	printf -v "$var" '%s' "$got"
}

# keep-test-capture.sh itself.
export TEGO_TEST_CAPTURE="$tmp/c1"
status_of st "$tree/scripts/keep-test-capture.sh" step 0 "$pass_stream"
check "a passed run exits 0 and says nothing" test "$st" = 0 -a ! -s "$tmp/err" -a ! -s "$tmp/out"
check "a passed run keeps timing and slowest in latest, nothing else" only_two "$TEGO_TEST_CAPTURE/step/latest"
check "the tool's files are the ones kept" is "$TEGO_TEST_CAPTURE/step/latest/timing.tsv" timing
status_of st "$tree/scripts/keep-test-capture.sh" step 0 "$pass_stream"
check "the next pass replaces latest, it does not add a folder" dirs_in "$TEGO_TEST_CAPTURE/step" 1
mkdir "$tmp/shots"
echo picture >"$tmp/shots/a.png"
status_of st "$tree/scripts/keep-test-capture.sh" step 1 "$fail_stream" "$tmp/shots"
kept=$(find "$TEGO_TEST_CAPTURE/step" -mindepth 1 -maxdepth 1 -type d -name '2*' | head -n 1)
check "a failed run still exits 0: the step's own status is the caller's" test "$st" = 0
check "a failed run says where, on standard error only" grep -qx "keep-test-capture: kept in $kept" "$tmp/err"
check "a failed run's folder is its own, beside latest" test -n "$kept" -a -d "$TEGO_TEST_CAPTURE/step/latest"
check "the stream is kept, gzipped, whole" same_gz "$kept/stream.json.gz" "$fail_stream"
check "what the tool derived is kept" is "$kept/failures/INDEX.txt" fail
check "the pictures are kept" is "$kept/shots/a.png" picture
check "the tool read the whole stream" cmp -s "$kept/stream.seen" "$fail_stream"
status_of st "$tree/scripts/keep-test-capture.sh" step 1 "$fail_stream"
check "a second failure leaves a second folder; the first stays" dirs_in "$TEGO_TEST_CAPTURE/step" 3
st=0
STUB_TOOL_RC=7 "$tree/scripts/keep-test-capture.sh" broken 1 "$fail_stream" >"$tmp/out" 2>"$tmp/err" || st=$?
check "a tool that fails changes no status and is named" test "$st" = 0 -a -n "$(grep 'stand-in tool' "$tmp/err")"
status_of st "$tree/scripts/keep-test-capture.sh" nostream 1 "$tmp/missing.json"
check "no stream: exit 0, a line saying nothing was kept" test "$st" = 0 -a -n "$(grep 'nothing kept' "$tmp/err")"
status_of st "$tree/scripts/keep-test-capture.sh" ../x 0 "$pass_stream"
check "a step name that is a path is refused" test "$st" = 2

# gated-test.sh: the text is skipgate.sh's over the same stream, the status is go test's or the gate's, and a failure
# leaves its folder.
export TEGO_TEST_CAPTURE="$tmp/c2"
(cd "$tree" && ./scripts/skipgate.sh test/unit-skips.txt "$fail_stream") >"$tmp/want-fail.txt" 2>&1 || true
(cd "$tree" && ./scripts/skipgate.sh test/unit-skips.txt "$pass_stream") >"$tmp/want-pass.txt" 2>&1 || true
STUB_STREAM=$pass_stream STUB_RC=0 status_of st "$tree/scripts/gated-test.sh" test/unit-skips.txt 0 ./...
check "gated-test: a pass exits 0 with nothing on standard error" test "$st" = 0 -a ! -s "$tmp/err"
check "gated-test: a pass's text is skipgate's, byte for byte" cmp -s "$tmp/out" "$tmp/want-pass.txt"
check "gated-test: a pass keeps timing and slowest under the list's name" only_two "$TEGO_TEST_CAPTURE/unit-skips/latest"
STUB_STREAM=$fail_stream STUB_RC=1 status_of st "$tree/scripts/gated-test.sh" test/unit-skips.txt 0 ./...
check "gated-test: a failure exits 1" test "$st" = 1
check "gated-test: a failure's text is skipgate's, byte for byte" cmp -s "$tmp/out" "$tmp/want-fail.txt"
check "gated-test: a failure's standard error is the one line" test "$(wc -l <"$tmp/err")" = 1 -a -n "$(grep '^keep-test-capture: kept in ' "$tmp/err")"
check "gated-test: a failure leaves its folder beside latest" dirs_in "$TEGO_TEST_CAPTURE/unit-skips" 2
STUB_STREAM=$pass_stream STUB_RC=0 STUB_TOOL_RC=3 status_of st "$tree/scripts/gated-test.sh" test/unit-skips.txt 0 ./...
check "gated-test: a broken tool does not fail a passing run" test "$st" = 0
STUB_STREAM=$pass_stream STUB_RC=1 status_of st "$tree/scripts/gated-test.sh" test/unit-skips.txt 0 ./...
check "gated-test: go test's own failure still fails the step whatever the stream says" test "$st" = 1

# What the tests leave in their temporary folder: a passed run that left something fails and names it, whatever is in the
# folder other jobs share; a failed run is not asked; the folder itself goes either way.
mkdir "$tmp/shared" "$tmp/shared/another-jobs"
leaves() { # leaves STREAM RC NAME SCRIPT...: SCRIPT over a stand-in go that leaves the folder NAME (or nothing)
	local stream=$1 rc=$2 name=$3
	shift 3
	STUB_STREAM=$stream STUB_RC=$rc STUB_LEAVES=$name TEGO_TEST_TMPDIR="$tmp/shared" TEGO_CHROME=true status_of st "$@"
}
for script in "gated-test.sh test/unit-skips.txt 0 ./..." chrome-tests.sh; do
	name=${script%%.sh*}
	# shellcheck disable=SC2086 # the script and its arguments
	leaves "$pass_stream" 0 left-behind "$tree/scripts/"$script
	check "$name: a passed run whose tests left a folder fails and names it" test "$st" = 1 -a "$(grep -cE "^$name: the tests passed and left|^  left-behind\$" "$tmp/err")" = 2 -a -z "$(grep another-jobs "$tmp/err")"
	# shellcheck disable=SC2086
	leaves "$pass_stream" 0 "" "$tree/scripts/"$script
	check "$name: a passed run that left nothing passes, beside another job's folder" test "$st" = 0 -a ! -s "$tmp/err"
	# shellcheck disable=SC2086
	leaves "$pass_stream" 0 tego-kept-4711-42 "$tree/scripts/"$script
	check "$name: the folder a test binary cannot remove itself does not count" test "$st" = 0 -a ! -s "$tmp/err"
	# shellcheck disable=SC2086
	leaves "$fail_stream" 1 left-behind "$tree/scripts/"$script
	check "$name: a failed run is not asked what it left" test "$st" = 1 -a -z "$(grep left-behind "$tmp/err")"
	check "$name: its own folder is gone" dirs_in "$tmp/shared" 1
done

# chrome-tests.sh: the browser is a stand-in that exists; the text is skipgate.sh's after the font line.
export TEGO_TEST_CAPTURE="$tmp/c3" TEGO_CHROME=true
printf '# no skip is allowed in the browser tests\n' >"$tmp/chrome-skips.txt"
(cd "$tree" && ./scripts/skipgate.sh "$tmp/chrome-skips.txt" "$fail_stream") >"$tmp/want-fail.txt" 2>&1 || true
STUB_STREAM=$fail_stream STUB_RC=1 status_of st "$tree/scripts/chrome-tests.sh"
check "chrome-tests: a failure exits 1" test "$st" = 1
# The run's own skip list is a file of its scratch folder: skipgate prints its path.
list_masked() { sed 's#allowed by [^ ]* or not#allowed by LIST or not#' "$1"; }
check "chrome-tests: the text after the font line is skipgate's, byte for byte" test "$(grep -v '^chrome-tests: system-ui' "$tmp/out" | sed 's#allowed by [^ ]* or not#allowed by LIST or not#' | cmp - <(list_masked "$tmp/want-fail.txt") && echo same)" = same
# This script sets only the temporary folder for the tests: a caller who names no folder gives go exactly the command it
# always had; one who names a folder has it passed on, and a failed run's folder gets a copy.
want_args="args=test -count=1 -p 1 -json -timeout 45m -tags chrome -run ^(TestPage)\$ -skip ^(TestFinishOwnerGalleryInChrome|TestLogsShotsInChrome|TestLiveShotsInChrome|TestInteriorsDisclosuresAndNoScriptInChrome|TestA1NativeRecoveryInChrome|TestFinishPackageNativeInChrome|TestFinishZoomAndSpacingInChrome|TestBuilderMatrixInChrome|TestInteriorsMatrixInChrome|TestA1PagesMatrixInChrome|TestPagePackageMatrixInChrome|TestTourNoScriptMatrixInChrome|TestFinishSupplementalMatrixInChrome|TestTourMatrixInChrome)\$ ./web"
check "chrome-tests: a caller who names no folder gives go no TEGO_CHROME_SHOTS and the command it always had" test "$(sed 's# -exec [^ ]*/testshard -tmp [^ ]*/g.... -table [^ ]*/shards.txt##' "$tmp/note")" = "shots=unset $want_args"
kept=$(find "$TEGO_TEST_CAPTURE/chrome" -mindepth 1 -maxdepth 1 -type d -name '2*' | head -n 1)
check "chrome-tests: a failed run without a folder keeps no pictures" test ! -e "$kept/shots"
mkdir -p "$tmp/mine"
STUB_STREAM=$fail_stream STUB_RC=1 TEGO_CHROME_SHOTS="$tmp/mine" status_of st "$tree/scripts/chrome-tests.sh"
check "chrome-tests: a folder the caller names is the one go is given" grep -q "^shots=$tmp/mine args=" "$tmp/note"
kept=$(find "$TEGO_TEST_CAPTURE/chrome" -mindepth 1 -maxdepth 1 -type d -name '2*' | sort | tail -n 1)
check "chrome-tests: a failed run's folder holds a copy of the caller's folder" is "$kept/shots/page.png" picture
STUB_STREAM=$pass_stream STUB_RC=0 TEGO_CHROME_SHOTS="$tmp/mine" status_of st "$tree/scripts/chrome-tests.sh"
check "chrome-tests: a passed run keeps no pictures" only_two "$TEGO_TEST_CAPTURE/chrome/latest"

# The default path: no TEGO_TESTCAP, so the wrapper builds the tool with go build and uses it; a build that fails keeps
# nothing, says so once, and changes no status.
export TEGO_TEST_CAPTURE="$tmp/c5"
STUB_STREAM=$fail_stream STUB_RC=1 status_of st env -u TEGO_TESTCAP "$tree/scripts/gated-test.sh" test/unit-skips.txt 0 ./...
kept=$(find "$TEGO_TEST_CAPTURE/unit-skips" -mindepth 1 -maxdepth 1 -type d -name '2*' 2>/dev/null | head -n 1 || true)
check "default path: a built tool reads the stream of a failed gate step" test "$st" = 1 -a -n "$kept" -a -f "$kept/stream.seen"
STUB_STREAM=$fail_stream STUB_RC=1 STUB_BUILD_FAIL=1 status_of st env -u TEGO_TESTCAP "$tree/scripts/gated-test.sh" test/unit-skips.txt 0 ./...
check "default path: a tool that does not build keeps nothing and says so" test "$st" = 1 -a -n "$(grep 'tools/testcap does not build: nothing kept' "$tmp/err")" -a "$(find "$TEGO_TEST_CAPTURE/unit-skips" -mindepth 1 -maxdepth 1 -type d -name '2*' 2>/dev/null | wc -l)" = 1
(cd "$tree" && ./scripts/skipgate.sh test/unit-skips.txt "$fail_stream") >"$tmp/want-gated-fail.txt" 2>&1 || true
check "default path: the text of a step whose tool does not build is still skipgate's" cmp -s "$tmp/out" "$tmp/want-gated-fail.txt"
STUB_STREAM=$pass_stream STUB_RC=0 STUB_BUILD_FAIL=1 status_of st env -u TEGO_TESTCAP "$tree/scripts/chrome-tests.sh"
check "default path: a chrome step whose tool does not build still passes" test "$st" = 0

# A tool that outlives TEGO_TESTCAP_TIMEOUT is ended: the warning says nothing was kept, the stream of a failed run is
# kept all the same, and no status changes.
export TEGO_TEST_CAPTURE="$tmp/c6"
STUB_TOOL_SLEEP=5 TEGO_TESTCAP_TIMEOUT=1 status_of st "$tree/scripts/keep-test-capture.sh" slow 0 "$pass_stream"
check "a tool that runs out of time on a passed run: warned, exit 0, nothing written" test "$st" = 0 -a -n "$(grep 'nothing kept, the tool ran out of time' "$tmp/err")" -a ! -e "$TEGO_TEST_CAPTURE/slow/latest"
STUB_TOOL_SLEEP=5 TEGO_TESTCAP_TIMEOUT=1 status_of st "$tree/scripts/keep-test-capture.sh" slow 1 "$fail_stream"
kept=$(find "$TEGO_TEST_CAPTURE/slow" -mindepth 1 -maxdepth 1 -type d -name '2*' | head -n 1)
check "a tool that runs out of time on a failed run: warned, exit 0, only the stream kept" test "$st" = 0 -a -n "$(grep 'nothing kept, the tool ran out of time' "$tmp/err")" -a -f "$kept/stream.json.gz" -a ! -e "$kept/timing.tsv"

# Retention: the newest TEGO_TEST_CAPTURE_KEEP failed-run folders stay; what is removed is a real folder of a run's name
# directly inside ROOT/NAME, never a link, a folder of another name, another step's folder or anything a link leads to.
export TEGO_TEST_CAPTURE="$tmp/c7"
steps=$TEGO_TEST_CAPTURE/step
mkdir -p "$steps" "$TEGO_TEST_CAPTURE/other/20200101T000000Z-1" "$tmp/victim" "$tmp/victim2"
echo mine >"$tmp/victim/file"
echo mine >"$tmp/victim2/file"
for n in 1 2 3 4 5; do mkdir -p "$steps/2020010${n}T000000Z-$n"; done
mkdir -p "$steps/notes" "$steps/1Z-1"
ln -s "$tmp/victim" "$steps/20190101T000000Z-7"
TEGO_TEST_CAPTURE_KEEP=3 status_of st "$tree/scripts/keep-test-capture.sh" step 1 "$fail_stream"
left=$(find "$steps" -mindepth 1 -maxdepth 1 -type d -name '2*' -printf '%f\n' | sort | tr '\n' ' ')
# The run's own folder is the one that is not planted: by its name, never by its time (a planted folder made a clock tick
# after the victim's file is newer than it too, and which of them a listing gives first is the directory's order).
new=$(find "$steps" -mindepth 1 -maxdepth 1 -type d -name '2*' ! -name '2020010[1-5]T000000Z-[1-5]' -printf '%f\n')
check "retention: the newest three remain, the older planted folders are removed" test "$left" = "20200104T000000Z-4 20200105T000000Z-5 $new "
check "retention: a link of a run's name, a folder of another name and another step's folder stay" test -L "$steps/20190101T000000Z-7" -a -d "$steps/notes" -a -d "$TEGO_TEST_CAPTURE/other/20200101T000000Z-1"
check "retention: what the link leads to is untouched" is "$tmp/victim/file" mine
check "retention: a folder that looks like a run's but is not named like one is left, with a line" test -d "$steps/1Z-1" -a -n "$(grep 'left .*1Z-1: not a run folder' "$tmp/err")"
ln -s "$tmp/victim2" "$steps/latest"
status_of st "$tree/scripts/keep-test-capture.sh" step 0 "$pass_stream"
check "latest as a link: refused, the target untouched, a line says so, exit 0" test "$st" = 0 -a -L "$steps/latest" -a -n "$(grep 'left .*latest' "$tmp/err")" -a "$(cat "$tmp/victim2/file")" = mine
# A usage mistake is the one status the wrapper returns.
status_of st "$tree/scripts/keep-test-capture.sh" step 1
check "too few arguments: exit 2" test "$st" = 2
exit "$fail"
