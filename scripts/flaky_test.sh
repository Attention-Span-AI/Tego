#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Tests flaky.sh with a stand-in go that "compiles" a test into a script, so no real test runs and no busy loop is long:
# the table's pass counts alone and under load (a test that fails only in its second series, one that always fails, one
# that skips, one that does not build), the tags reaching the compile, the exit status, a name pattern, a list line
# with no test, and a running gate refusing the run. The real tests are never run.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script="$here/flaky.sh"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/tego-flaky-test.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT INT TERM
fail=0
mkdir -p "$tmp/tree/pkg/good" "$tmp/tree/pkg/flaky" "$tmp/tree/pkg/broken" "$tmp/tree/pkg/skips" "$tmp/tree/pkg/x"
export FLAKY_ROOT="$tmp/tree"

# The stand-in go: `go test -c -o BIN [-tags T] PKG` writes BIN, a script that counts its own runs in BIN.n and, by
# the test's name in its -test.run, passes, fails every time, fails only its fifth run (the second series' second run
# at COUNT 3), or skips. A package named ./broken does not build. The tags it was given are kept in BIN.tags.
cat >"$tmp/go" <<'GOEOF'
#!/bin/bash
# `go tool test2json -p PKG`: the run's text goes on as the stream, the package noted.
if [ "$1" = tool ] && [ "$2" = test2json ] && [ "$3" = -p ]; then echo "$4" >>"$STUB_PKGS"; cat; exit 0; fi
[ "$1" = test ] && [ "$2" = -c ] || { echo "stand-in go: unexpected $*" >&2; exit 9; }
shift 2
bin="" tags="" pkg=""
while [ $# -gt 0 ]; do
	case $1 in
	-o) bin=$2; shift 2 ;;
	-tags) tags=$2; shift 2 ;;
	*) pkg=$1; shift ;;
	esac
done
[ "$pkg" != ./broken ] || { echo "build failed: no such package" >&2; exit 1; }
echo "$tags" >"$bin.tags"
cat >"$bin" <<'BINEOF'
#!/bin/bash
self=$0
n=$(cat "$self.n" 2>/dev/null || echo 0); n=$((n + 1)); echo $n >"$self.n"
while [ $# -gt 0 ]; do [ "$1" = -test.run ] && run=$2; shift; done
t=${run#^}; t=${t%\$}
case $t in
TestBroken) echo "--- FAIL: $t (0.00s)"; exit 1 ;;
TestFlaky) [ $n -eq 5 ] && { echo "--- FAIL: $t (0.00s)"; exit 1; } ;;
TestSkips) echo "--- SKIP: $t (0.00s)"; exit 0 ;;
esac
echo "--- PASS: $t (0.00s)"
BINEOF
chmod +x "$bin"
GOEOF
chmod +x "$tmp/go"

cat >"$tmp/list" <<'LISTEOF'
# a comment, then a blank line

./pkg/good TestGood - # passes both ways
./pkg/flaky TestFlaky integration # fails its fifth run
./pkg/broken TestBroken - # fails always
./pkg/skips TestSkips - # skips
./broken TestNoBuild - # does not build
LISTEOF

run() { # run NAME WANT_EXIT ARGS...: flaky.sh over the stand-in list, output in $tmp/out
	local name=$1 want=$2 got=0
	shift 2
	GO="$tmp/go" FLAKY_LIST="$tmp/list" FLAKY_NO_GATE_CHECK=1 FLAKY_WORK="$tmp/w$RANDOM" "$script" "$@" >"$tmp/out" 2>&1 || got=$?
	if [ "$got" = "$want" ]; then
		echo "ok   $name"
	else
		echo "FAIL $name: exit $got, want $want" >&2
		sed 's/^/     /' "$tmp/out" >&2
		fail=1
	fi
}
expect() { # expect NAME PATTERN
	if ! grep -Eq -- "$2" "$tmp/out"; then
		echo "FAIL $1: the output lacks '$2'" >&2
		sed 's/^/     /' "$tmp/out" >&2
		fail=1
	fi
}

run "a failing run, a build failure and a skip exit 1" 1 -n 3 -b 1
expect "a test that passes both ways" '^TestGood +3/3 +3/3 *$'
expect "a test that fails one run under load" '^TestFlaky +3/3 +2/3 +FAILED 0 alone, 1 loaded'
expect "a test that always fails" '^TestBroken +0/3 +0/3 +FAILED 3 alone, 3 loaded'
expect "a skipped run is not a pass" '^TestSkips +0/3 +0/3 +skipped 3 alone, 3 loaded'
expect "a test that does not build" '^TestNoBuild +build failed'
expect "the runs and loops are in the header" '3 runs each, 1 busy loops'

run "the one test that passes, picked by a pattern, exits 0" 0 -n 2 -b 1 '^TestGood$'
expect "a pattern keeps one row" '^TestGood +2/2 +2/2'
if grep -q TestFlaky "$tmp/out"; then
	echo "FAIL pattern: another test ran" >&2
	fail=1
fi
expect "the all-passed line" 'every run passed'

run "a pattern that matches nothing is a use error" 2 -n 1 -b 1 '^TestNone$'
run "COUNT must be a number" 2 -n x
printf './pkg/x\n' >"$tmp/list"
run "a list line with no test is a use error" 2 -n 1 -b 1

printf './pkg/flaky TestFlaky integration # t\n' >"$tmp/list"
w="$tmp/w-tags"
GO="$tmp/go" FLAKY_LIST="$tmp/list" FLAKY_NO_GATE_CHECK=1 FLAKY_WORK="$w" "$script" -n 1 -b 1 >"$tmp/out" 2>&1 || true
if [ "$(cat "$w/bin/1.test.tags")" != integration ]; then
	echo "FAIL tags: the compile got '$(cat "$w/bin/1.test.tags")'" >&2
	fail=1
else
	echo "ok   the build tags reach the compile"
fi
printf './pkg/good TestGood - # t\n' >"$tmp/list"
GO="$tmp/go" FLAKY_LIST="$tmp/list" FLAKY_NO_GATE_CHECK=1 FLAKY_WORK="$tmp/w-notags" "$script" -n 1 -b 1 >"$tmp/out" 2>&1 || true
if [ -n "$(cat "$tmp/w-notags/bin/1.test.tags")" ]; then
	echo "FAIL tags: '-' gave tags" >&2
	fail=1
else
	echo "ok   - means no tags"
fi

# A running gate refuses before anything is built: a stand-in systemctl that says active.
mkdir -p "$tmp/bin"
printf '#!/bin/sh\necho active\n' >"$tmp/bin/systemctl"
chmod +x "$tmp/bin/systemctl"
got=0
PATH="$tmp/bin:$PATH" GO="$tmp/go" FLAKY_LIST="$tmp/list" FLAKY_WORK="$tmp/w-gate" "$script" -n 1 -b 1 >"$tmp/out" 2>&1 || got=$?
if [ "$got" = 3 ] && grep -q "tego-gate.service is active" "$tmp/out" && [ ! -e "$tmp/w-gate/bin/1.test" ]; then
	echo "ok   a running gate refuses before anything is built"
else
	echo "FAIL gate: exit $got" >&2
	sed 's/^/     /' "$tmp/out" >&2
	fail=1
fi

# The capture: each run's output goes through go tool test2json to the capture tool, with the run's name as the label and
# one shared folder, and neither the table nor the exit status is different from a run without a tool or with a tool that
# fails. The stand-in tool keeps what it read under its label.
cat >"$tmp/tool" <<'TOOLEOF'
#!/bin/bash
dir="" label="" mode=""
while [ $# -gt 0 ]; do case $1 in -dir) dir=$2 ;; -label) label=$2 ;; -append) mode=append ;; esac; shift; done
[ -z "${STUB_TOOL_RC:-}" ] || exit "$STUB_TOOL_RC"
mkdir -p "$dir"
cat >"$dir/read.$label"
echo "$mode" >"$dir/mode.$label"
TOOLEOF
chmod +x "$tmp/tool"
cat >"$tmp/list" <<'LISTEOF'
./pkg/good TestGood - # passes both ways
./pkg/flaky TestFlaky integration # fails its fifth run
LISTEOF
table() { # table NAME WORK [ENV...]: the table of a run, with the work folder's name masked
	local name=$1 w=$2
	shift 2
	env "$@" GO="$tmp/go" FLAKY_LIST="$tmp/list" FLAKY_NO_GATE_CHECK=1 FLAKY_WORK="$w" "$script" -n 3 -b 1 2>&1 | sed "s#$w#WORK#g" >"$tmp/table.$name" || true
	grep -v 'tools/testcap does not build' "$tmp/table.$name" >"$tmp/table.$name.rest" || true
}
export STUB_PKGS="$tmp/pkgs"
table plain "$tmp/w-plain" X=1
table tool "$tmp/w-tool" TEGO_TESTCAP="$tmp/tool"
table broken "$tmp/w-broken" TEGO_TESTCAP="$tmp/tool" STUB_TOOL_RC=5
if cmp -s "$tmp/table.plain.rest" "$tmp/table.tool.rest" && cmp -s "$tmp/table.plain.rest" "$tmp/table.broken.rest"; then
	echo "ok   the table and its lines are the same with no tool, a tool and a tool that fails"
else
	echo "FAIL capture: the output changed" >&2
	diff "$tmp/table.plain.rest" "$tmp/table.tool.rest" >&2 || true
	diff "$tmp/table.plain.rest" "$tmp/table.broken.rest" >&2 || true
	fail=1
fi
if grep -q 'flaky.sh: tools/testcap does not build (WORK/logs/testcap.build): the runs are counted and kept without a capture' "$tmp/table.plain" && ! grep -q 'does not build' "$tmp/table.tool"; then
	echo "ok   a tool that does not build is said once, and a given tool is not built"
else
	echo "FAIL capture: the build warning: $(grep -c 'does not build' "$tmp/table.plain") with no tool, $(grep -c 'does not build' "$tmp/table.tool") with one" >&2
	fail=1
fi
cap="$tmp/w-tool/logs/capture"
if [ "$(find "$cap" -name 'read.*' | wc -l)" = 12 ] && grep -q -- '--- FAIL: TestFlaky' "$cap/read.TestFlaky.load.2" &&
	grep -q -- '--- PASS: TestGood' "$cap/read.TestGood.alone.1" && [ "$(cat "$cap/mode.TestGood.alone.1")" = append ]; then
	echo "ok   each of the 12 runs reaches the tool under its own label, as a stream to append"
else
	echo "FAIL capture: the runs the tool read: $(find "$cap" 2>&1 | tr '\n' ' ')" >&2
	fail=1
fi
if grep -qx 'pkg/flaky' "$tmp/pkgs" && grep -qx 'pkg/good' "$tmp/pkgs"; then
	echo "ok   the package is named to test2json without its ./"
else
	echo "FAIL capture: test2json was told $(tr '\n' ' ' <"$tmp/pkgs")" >&2
	fail=1
fi
exit "$fail"
