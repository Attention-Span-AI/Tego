#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# flaky.sh [-n COUNT] [-b BURNERS] [-w WORK] [NAME-PATTERN]
#
# `make flaky`: every test test/flaky-tests.txt lists (one line each: package, test, build tags or -, then # and the reason
# it is listed), run COUNT times alone and COUNT times under BURNERS busy loops, and a table of the passes of each. A test
# that passes alone and fails under load names a wait, a measured time or a race with the machine, not a broken
# product; one that fails alone is broken. Every run's output stays in WORK/logs.
#
# Each test is compiled once (go test -c with its tags, CGO off as CI's integration step builds it) and runs from its
# package's folder in the empty-home isolated view: HOME, TMPDIR and GOTMPDIR are under WORK, so no tego state of the
# person running it is read or written (the tests that start a tego binary point it into their own folder through
# internal/testutil.TegoEnv). The busy loops are started here and ended here, each by its exact pid. It does not run
# while tego-gate.service is active (a busy loop beside a gate failed a load-sensitive test of it), and stops when the
# gate starts.
#
# What a failure leaves: each run's output, as before, and in WORK/logs/capture what tools/testcap reads out of it (the
# output is converted with go tool test2json): timing.tsv, one row for every test of every run (the first column names the
# run, TEST.alone.N or TEST.load.N), failures/ with each failed or unfinished test's whole output and, for a binary the
# timeout ended, the tests it was running. Nothing printed here or counted changes; a run the tool cannot
# read costs no count (TEGO_TESTCAP names the tool, else it is built from this checkout).
#
# Defaults: COUNT 10 (FLAKY_COUNT), BURNERS one per two CPUs (FLAKY_BURNERS), WORK a new folder under TMPDIR.
# NAME-PATTERN is a grep -E over the test names to run. Exit 1 when any run failed; 3 when a gate is active; 2 for use.
set -u
count=${FLAKY_COUNT:-10}
burners=${FLAKY_BURNERS:-$(($(nproc) / 2 + 1))}
work=${FLAKY_WORK:-}
while getopts n:b:w: o; do
	case $o in
	n) count=$OPTARG ;;
	b) burners=$OPTARG ;;
	w) work=$OPTARG ;;
	*) echo "usage: flaky.sh [-n COUNT] [-b BURNERS] [-w WORK] [NAME-PATTERN]" >&2; exit 2 ;;
	esac
done
shift $((OPTIND - 1))
pattern=${1:-.}
case $count$burners in *[!0-9]* | '') echo "flaky.sh: COUNT and BURNERS are numbers" >&2; exit 2 ;; esac
[ "$count" -ge 1 ] || { echo "flaky.sh: COUNT is at least 1" >&2; exit 2; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
root=${FLAKY_ROOT:-$here} # the module's folder: where the packages are
list=${FLAKY_LIST:-$here/test/flaky-tests.txt}
go=${GO:-go}
[ -f "$list" ] || { echo "flaky.sh: no list $list" >&2; exit 2; }
[ -n "$work" ] || work=$(mktemp -d "${TMPDIR:-/tmp}/tego-flaky.XXXXXX")
mkdir -p "$work/home" "$work/tmp" "$work/bin" "$work/logs"

gate_active() { [ -z "${FLAKY_NO_GATE_CHECK:-}" ] && [ "$(systemctl --user is-active tego-gate.service 2>/dev/null)" = active ]; }
if gate_active; then
	echo "flaky.sh: tego-gate.service is active: not starting a busy-loop run beside a gate" >&2
	exit 3
fi

real_home=$HOME
export HOME=$work/home TMPDIR=$work/tmp GOTMPDIR=$work/tmp GOFLAGS=-p=2 CGO_ENABLED=0
export GOCACHE=${GOCACHE:-$real_home/.cache/go-build} GOMODCACHE=${GOMODCACHE:-$real_home/go/pkg/mod} GOPATH=${GOPATH:-$real_home/go}

# The capture tool: TEGO_TESTCAP, else built from this checkout; without it the runs are counted and kept as before.
testcap=${TEGO_TESTCAP:-}
if [ -z "$testcap" ]; then
	if (cd "$here" && "$go" build -o "$work/bin/testcap" ./tools/testcap) >"$work/logs/testcap.build" 2>&1; then
		testcap=$work/bin/testcap
	else
		echo "flaky.sh: tools/testcap does not build ($work/logs/testcap.build): the runs are counted and kept without a capture" >&2
	fi
fi

# capture_run OUT LABEL: run OUT as a go test -json stream through the tool, into WORK/logs/capture; never changes a count.
capture_run() {
	[ -n "$testcap" ] || return 0
	"$go" tool test2json -p "$pkgname" <"$1" 2>/dev/null |
		timeout "${TEGO_TESTCAP_TIMEOUT:-120}" "$testcap" -dir "$work/logs/capture" -label "$2" -append 2>>"$work/logs/capture.err" || true
	return 0
}

pids=()
stop_burners() {
	[ "${#pids[@]}" -gt 0 ] && kill "${pids[@]}" 2>/dev/null
	pids=()
	return 0
}
trap stop_burners EXIT INT TERM
start_burners() {
	local i
	for ((i = 0; i < burners; i++)); do
		timeout 3000 sh -c 'while :; do :; done' >/dev/null 2>&1 &
		pids+=($!)
	done
}

# runs LABEL BIN DIR TEST: COUNT runs of one test; sets passed (the runs that ran the test and passed), skipped and
# failed; every run's output stays in WORK/logs.
runs() {
	local label=$1 bin=$2 dir=$3 test=$4 i out
	passed=0 skipped=0 failed=0
	for ((i = 1; i <= count; i++)); do
		if gate_active; then
			echo "flaky.sh: the gate started: stopping" >&2
			stop_burners
			exit 3
		fi
		out=$work/logs/$test.$label.$i.out
		if (cd "$dir" && timeout 900 "$bin" -test.count=1 -test.run "^${test}\$" -test.v >"$out" 2>&1) &&
			grep -q -- "^--- PASS: $test " "$out"; then
			passed=$((passed + 1))
		elif grep -q -- "^--- SKIP: $test " "$out"; then
			skipped=$((skipped + 1))
		else
			failed=$((failed + 1))
		fi
		capture_run "$out" "$test.$label.$i"
	done
}

rows=()
bad=0
n=0
while read -r pkg test tags _; do
	case $pkg in '' | '#'*) continue ;; esac
	[ -n "$test" ] || { echo "flaky.sh: $list: a line has no test: $pkg" >&2; exit 2; }
	[ "${tags:-}" = "-" ] && tags=""
	echo "$test" | grep -Eq -- "$pattern" || continue
	n=$((n + 1))
	bin=$work/bin/$n.test
	targs=(-c -o "$bin")
	[ -n "${tags:-}" ] && targs+=(-tags "$tags")
	if ! (cd "$root" && "$go" test "${targs[@]}" "$pkg") >"$work/logs/$test.build" 2>&1; then
		rows+=("$(printf '%-62s %-14s %s' "$test" "build failed" "$work/logs/$test.build")")
		bad=1
		continue
	fi
	dir=$root/${pkg#./}
	pkgname=${pkg#./}
	runs alone "$bin" "$dir" "$test"
	a="$passed/$count" af=$failed as=$skipped
	start_burners
	runs load "$bin" "$dir" "$test"
	stop_burners
	l="$passed/$count" lf=$failed ls=$skipped
	note=""
	[ $((as + ls)) -eq 0 ] || note="skipped $as alone, $ls loaded"
	[ $((af + lf)) -eq 0 ] || { note="FAILED $af alone, $lf loaded (output in $work/logs)"; bad=1; }
	rows+=("$(printf '%-62s %-14s %-14s %s' "$test" "$a" "$l" "$note")")
done <"$list"

printf '\n%-62s %-14s %-14s %s\n' "test" "alone" "under load" "($count runs each, $burners busy loops)"
printf '%s\n' "${rows[@]}"
[ "$n" -gt 0 ] || { echo "flaky.sh: no test of $list matches '$pattern'" >&2; exit 2; }
if [ "$bad" -ne 0 ]; then
	echo "flaky.sh: a run failed; the output of each failing run is in $work/logs" >&2
	exit 1
fi
echo "flaky.sh: every run passed"
