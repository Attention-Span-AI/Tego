#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# precommit.sh — `make precommit` and .githooks/pre-commit: CI's build-test job, run here before a commit, so a
# commit that job would fail is not made.
#
# The steps, in build-test's order: gofmt over the Go files git tracks or would add; go vet untagged and with
# -tags integration as CI vets them, then for Windows and macOS (scripts/vet-platforms.sh); golangci-lint with .golangci.yml, then
# again with its build-tags line emptied and unused off (the files the tags leave out, as CI's second lint run);
# the SPDX check; shellcheck over the tracked scripts when it is installed; scripts/check-skiplists.sh;
# scripts/check-exits.sh; scripts/check-fd.sh (ADR 0023's descriptor rules and
# ratchet, with the total held to the merge base with main when there is one); tools/rulecheck (ADR 0030: rule IDs unique in each
# spec, no dangling reference; then its -strict count, report only); tools/isocheck (no test harness can write the
# invoking user's ~/.tego or ~/.bash_history); the unit
# tests and the unprivileged integration tests, each as JSON through scripts/skipgate.sh with its list; the integration pass
# has the packages whose tests the tag changes (scripts/tag-twins.py), where CI's step has all of them. go test's
# own exit status is checked beside the gate's, since skipgate.sh judges skips and exits 0 over a failed test.
# Every go test step, in either mode, runs with -count=1 (gated-test.sh adds it too): go test's cache rechecks only
# the files the test process itself opens, so a test whose verdict comes from a go build, go list or a built binary it
# runs (the link gate, the binary-closure suites) replayed a stale pass.
# scripts/deadcode-report.sh (ADR 0029's ratchet, CI's deadcode-report job): an unreachable function nobody classified in
# tools/deadcode-allow.txt, a stale classification or an analysis that could not run fails here, not after the merge.
# The browser tests (-tags chrome: nothing else compiles them) run in their own job beside the integration tests, when
# google-chrome is on PATH ($TEGO_CHROME names another); without it, or with TEGO_PRECOMMIT_CHROME=0, the step is
# reported NOT RUN with the reason, and the gate ends with exit 3 and a verdict that names it, never "every step passed".
# TEGO_PRECOMMIT_CHROME=smoke (the default) leaves out the eleven matrix tests that take most of the time, full runs all
# (scripts/chrome-tests.sh, which CI's chrome-tests job runs too).
# Then the script self-tests build-test runs (install, coverage, bench-gate, timing-budgets, skipgate, release and
# the harness tests, and precommit_test.sh, which holds this list to ci.yml's), and actionlint when it is installed.
# Where tools/oss/export.py exists, the export's self-tests, and tools/oss/public_build.py: the public tree cut from
# this checkout must compile (go vet under the tag sets above and tegotesthooks; nothing is linked or run). The full gate
# also runs tools/oss/cut_test.py unrestricted (scripts/oss-cut-test.sh: the cut tree built, vetted and tested with -short,
# under a scratch home, with the caller's real ~/.tego checked unchanged), as its own job beside the integration tests; it
# appends one line per run to <scratch>/osscut/evidence.jsonl and removes the passing run's tree.
# govulncheck is not run: it needs the network. The absolute timing budgets themselves are not run here: they need
# an idle machine (`make budgets`, scripts/timing-budgets.sh; CI's bench-gate job), and the gated tests hold them to
# their unit-gate ceilings.
# The tests run in this user's systemd user manager (scripts/in-user-manager.sh), as CI's do.
# Every step that runs tests (the unit, tegotesthooks, integration and browser tests, the script and export self-tests, the public cut
# tree, the private layer's) runs under tools/leftover: a process a test started that is still there when the step's command has ended
# fails the step, is named with its command line and is ended.
#
# Every step runs, and the script reports each one's result (with its duration) and fails if any failed.
#
# Steps run concurrently (scripts/precommit-runner.sh). The static checks come first and everything that runs tests waits
# for them: the lint job, the longest, starts first. Then all the test jobs side by side (go test -p sized to the job
# budget), the longest first: the integration tests, the browser tests, the unit tests, the public cut tree, the tegotesthooks
# tests; then the script self-tests. Until 2026-12-23 the self-tests ran in the
# lint job and the unit tests had a phase to themselves, so one job ran alone for 32 of the gate's 66 minutes (a gate of
# three jobs). At most TEGO_PRECOMMIT_JOBS jobs run at once; the default is
# min(nproc/2, memory/2 GB, idle cores/2) and never below 1, idle cores being the CPUs less the one-minute load
# average (a gate started on a busy machine took cores from the work already there), the memory being the lower of
# MemAvailable and what each of this process's cgroups has left (memory.max less memory.current without its inactive page cache: the gate's slice is
# shared). TEGO_PRECOMMIT_JOBS=1 runs every step one after another in the order above. Each step's output is kept apart and printed in that fixed order,
# with its duration, whatever finished first; a step that is killed, or never reported, is a failure.
#
# Modes (docs/OPERATIONS.md, "Precommit modes"): with no TEGO_PRECOMMIT_SINCE, the full gate above, which every
# merge to main runs. With TEGO_PRECOMMIT_SINCE=<rev> (`make precommit-affected BASE=<rev>`), the change-scoped
# check for in-between runs: tools/affected compares the tree with the merge base of HEAD and <rev> and prints what
# it selects and why; a global input (go.mod, the gate's scripts and lists, tools/, internal/testutil/, ...) runs
# the full gate; Markdown and page entries (changes/, docs/**.frag) alone run the docs gate (rulecheck, check-spdx,
# the tests that read Markdown); anything else runs gofmt, the vets and lints over the affected packages, check-spdx,
# check-licenses, check-skiplists, check-exits, check-fd, rulecheck, isocheck, shellcheck over the changed scripts and
# the selected tests through the same skip lists. It is never a replacement for the full gate. The verdict line says
# which mode passed: only the full gate prints "precommit: every step passed"; `make precommit` and the commit hook
# clear TEGO_PRECOMMIT_SINCE.
#
# Usage: scripts/precommit.sh   (from anywhere in the checkout; enable the hook with
#   `git config core.hooksPath .githooks`)
# Environment: TEGO_PRECOMMIT_JOBS (jobs at once), TEGO_PRECOMMIT_SINCE (the scoped mode's base revision),
#   GO (go), GOLANGCI_LINT (golangci-lint), SHELLCHECK
#   (shellcheck), ACTIONLINT (actionlint).
#   TEGO_PRECOMMIT_CHROME (smoke, full or 0), TEGO_CHROME (the browser), TEGO_CHROME_TIMEOUT (the chrome step's alarm),
#   TEGO_PRECOMMIT_OSSCUT_TIMEOUT (the public cut-tree step's overall alarm, seconds).
# Exit: 0 when every step passed, 1 when one failed, 2 on a bad TEGO_PRECOMMIT_JOBS, 3 when none failed but a step could
# not run (the verdict names it).
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
GO="${GO:-go}"
LINT="${GOLANGCI_LINT:-golangci-lint}"
SHELLCHECK="${SHELLCHECK:-shellcheck}"
ACTIONLINT="${ACTIONLINT:-actionlint}"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/tego-precommit.XXXXXX")"
# shellcheck source=scripts/precommit-runner.sh
. ./scripts/precommit-runner.sh
# A step still running when the script ends (an interrupt) is stopped with it, and so is what it started.
trap 'pc_stop; rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM
# shellcheck disable=SC2034 # read by the sourced runner
PC_TMP="$tmp"

# default_jobs: min(nproc/2, GB/2, idle cores/2), GB being MemAvailable or the least any of this process's cgroups has
# left (memory.max less memory.current: a VM or another gate in the same slice holds part of it), and idle cores the
# CPUs less the one-minute load average (a gate starting beside other builds, tests or guests otherwise took the whole
# machine on top of them, and its timing tests then ran slow and failed). inactive_file is taken
# off memory.current, as MemAvailable counts it: the page cache of the builds before this gate stays charged to the
# slice, and counted as used it turned a parallel gate into a serial one with nothing else running.
# It prints the number on stdout and, on stderr, one line saying what each limit allowed and which one decided (the
# gate's log shows it); a load it cannot read is no limit, and the line says so.
# PC_SYSROOT: a tree holding proc/meminfo, proc/loadavg and sys/fs/cgroup in place of the real ones (precommit_test.sh's fixture).
default_jobs() {
	local n gb cg lim cur cache free j cj mj lj load why root="${PC_SYSROOT:-}/sys/fs/cgroup"
	n="$(nproc 2>/dev/null || echo 2)"
	gb="$(awk '/^MemAvailable:/{print int($2/1048576)}' "${PC_SYSROOT:-}/proc/meminfo" 2>/dev/null)"
	gb="${gb:-2}"
	cg="$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null)"
	while [ -n "$cg" ]; do
		lim="$(cat "$root$cg/memory.max" 2>/dev/null)"
		cur="$(cat "$root$cg/memory.current" 2>/dev/null)"
		cache="$(awk '$1 == "inactive_file" { print $2 }' "$root$cg/memory.stat" 2>/dev/null)"
		case "$cur" in '' | *[!0-9]*) cur=0 ;; esac
		case "$cache" in '' | *[!0-9]*) cache=0 ;; esac
		cur=$((cache < cur ? cur - cache : 0))
		case "$lim" in '' | max | *[!0-9]*) ;; *)
			free=$((lim > cur ? lim - cur : 0))
			[ $((free / 1073741824)) -lt "$gb" ] && gb=$((free / 1073741824))
			;;
		esac
		[ "$cg" != / ] || break
		cg="$(dirname "$cg")"
	done
	cj=$((n / 2))
	mj=$((gb / 2))
	load="$(awk 'NR == 1 && $1 ~ /^[0-9]+(\.[0-9]+)?$/ { print $1 }' "${PC_SYSROOT:-}/proc/loadavg" 2>/dev/null)"
	lj=
	[ -z "$load" ] || lj="$(awk -v n="$n" -v l="$load" 'BEGIN { j = int((n - l) / 2); print (j < 1 ? 1 : j) }')"
	j=$cj why=cpus
	[ "$mj" -ge "$j" ] || { j=$mj why=memory; }
	[ -z "$lj" ] || [ "$lj" -ge "$j" ] || { j=$lj why=load; }
	[ "$j" -ge 1 ] || j=1
	echo "precommit: jobs: $j of cpus $n (allows $cj), memory ${gb} GB (allows $mj), one-minute load ${load:-unknown} (allows ${lj:-no limit}); the lowest decides: $why" >&2
	echo "$j"
}
if [ -n "${TEGO_PRECOMMIT_JOBS:-}" ]; then
	PC_JOBS=$TEGO_PRECOMMIT_JOBS
	echo "precommit: jobs: $PC_JOBS, as TEGO_PRECOMMIT_JOBS says (cpus, memory and load are not consulted)"
else
	PC_JOBS="$(default_jobs)"
fi
case "$PC_JOBS" in '' | *[!0-9]* | 0)
	echo "precommit: TEGO_PRECOMMIT_JOBS must be a positive integer, not '$PC_JOBS'" >&2
	exit 2
	;;
esac
# go test -p for the test passes: the job budget. JOBS=1 leaves go test's own default.
test_p=()
[ "$PC_JOBS" -le 1 ] || test_p=(-p "$PC_JOBS")
# The longest jobs start first: both golangci-lint runs (about 7 min) before the vets, and the integration tests, the
# browser tests and the unit tests (27, 21 and 21 min on 2026-12-23) before the cut tree and the script self-tests.
# shellcheck disable=SC2034 # read by the sourced runner
PC_FIRST="lint integration chrome unit osscut hooks"

# leaves_nothing COMMAND...: COMMAND under tools/leftover, which fails it when a process it started is still there after it has ended, names that
# process and ends it. Every step that runs tests runs its command through this.
leaves_nothing() { "$tmp/leftover" "$@"; }

gofmt_clean() { ./scripts/gofmt-clean.sh; }
govet() {
	local tags=$1
	shift
	if [ "$tags" = - ]; then "$GO" vet "$@"; else "$GO" vet -tags "$tags" "$@"; fi
}
lint_tagged() { "$LINT" run --config .golangci.yml "$@"; }
lint_untagged() { GOLANGCI_LINT="$LINT" ./scripts/lint-untagged.sh "$@"; }
shellcheck_all() {
	# The tree's own files, not the index's (a deletion not yet staged would fail here), and the hook, which has no .sh.
	{ ./scripts/tree-files.sh | grep -zE '\.sh$'; printf '.githooks/pre-commit\0'; } | xargs -0 "$SHELLCHECK" -e SC1091
}
shellcheck_files() { "$SHELLCHECK" -e SC1091 "$@"; }
check_spdx() { ./scripts/check-spdx.sh; }
check_paths() { python3 -I ./scripts/check-paths.py; }
check_licenses() { GO="$GO" ./scripts/check-licenses.sh; }
check_skiplists() { ./scripts/check-skiplists.sh; }
check_exits() { GO="$GO" ./scripts/check-exits.sh; }
vet_platforms() { GO="$GO" ./scripts/vet-platforms.sh; }
rulecheck() { "$GO" run ./tools/rulecheck; }
# Report only, never a failure: the rules no Test/Fuzz doc comment or t.Run name cites (rulecheck -strict).
rulecheck_strict() { "$GO" run ./tools/rulecheck -strict 2>&1 | sed -n 's/^rulecheck: strict: //p'; }
isocheck() { "$GO" run ./tools/isocheck; }
# deadcode_ratchet: CI's deadcode-report job (ADR 0029 (4)): production reachability under the four tag sets on both
# architectures, and the ratchet: a function nothing classified in tools/deadcode-allow.txt, a stale classification or an
# analysis that could not run fails. The output directory must be new, so it is under the gate's own temporary one.
deadcode_ratchet() { TEGO_DEADCODE_GO="$GO" ./scripts/deadcode-report.sh -o "$tmp/deadcode"; }
actionlint_run() { "$ACTIONLINT"; }
# oss_cut_test: the unrestricted public cut-tree target (make oss-cut-test with no base and no package list), its
# evidence line kept in the scratch folder's evidence.jsonl and the passing run's tree removed (a failed run's stays).
# It builds, vets and tests with go -p of the gate's job budget (PC_JOBS, as the test passes do; the cut test's own
# default is 1) and under an overall alarm, TEGO_PRECOMMIT_OSSCUT_TIMEOUT seconds (default 2700: 45 minutes, a ceiling
# until a full run is measured): on expiry the processes it started are killed and the step fails with a message that
# names the alarm, instead of holding the gate open.
oss_cut_test() { GO="$GO" leaves_nothing ./scripts/oss-cut-test.sh --discard-tree --jobs "$PC_JOBS" --timeout "${TEGO_PRECOMMIT_OSSCUT_TIMEOUT:-2700}"; }
# script_tests: the shell self-tests build-test runs (make release-test, install-test, skipgate-test, coverage-test,
# bench-gate-test, budgets-test and harness-test), up to PC_JOBS of them side by side: each works in a
# temporary folder of its own and has its own leftover. The eight longest come first (456 to 88 s of 2557 in all, measured
# on 2026-12-24 with four at once). One that left no mark of its pass failed, whatever ended it.
script_tests() {
	local t i=0 st=0 dir="$tmp/script-tests"
	local -a all=(
		scripts/install_test.sh scripts/install_mac_test.sh test/e2e/kt5_test.sh test/e2e/overhead/run_test.sh test/e2e/lib_test.sh scripts/regen_test.sh scripts/guide-pdfs_test.sh
		scripts/install_windows_test.sh scripts/bench-gate_test.sh scripts/timing-budgets_test.sh scripts/gate-cost_test.sh scripts/check-spdx_test.sh scripts/check-paths_test.sh
		scripts/check-licenses_test.sh scripts/scrub-capture_test.sh scripts/fuzz-corpus_test.sh scripts/fuzz-targets_test.sh scripts/vet-platforms_test.sh scripts/tag-twins_test.sh
		scripts/deadcode-report_test.sh scripts/skipgate_test.sh scripts/flaky_test.sh scripts/keep-test-capture_test.sh scripts/demo-credentials_test.sh scripts/demo-reset_test.sh
		scripts/cleanup-guards_test.sh scripts/ready_test.sh scripts/release_test.sh scripts/check-control-pin_test.sh
		scripts/check-release-tags_test.sh scripts/tree-files_test.sh scripts/precommit_test.sh scripts/fd-churn_test.sh
		scripts/check-fd_test.sh scripts/check-edgelint_test.sh test/e2e/pydeps_test.sh
		test/e2e/kt4_test.sh test/e2e/kt2_pairs_test.sh test/e2e/m0_demo_test.sh test/e2e/overhead/kt3_test.sh test/e2e/overhead/bench_test.sh
	)
	mkdir -p "$dir"
	# The python helpers some self-tests run leave no __pycache__ in the tree.
	export PYTHONDONTWRITEBYTECODE=1
	for t in "${all[@]}"; do
		[ "$(jobs -rp | wc -l)" -lt "$PC_JOBS" ] || wait -n
		i=$((i + 1))
		{ leaves_nothing "./$t" >"$dir/$i.out" 2>&1 && : >"$dir/$i.ok"; } &
	done
	wait
	i=0
	for t in "${all[@]}"; do
		i=$((i + 1))
		[ -e "$dir/$i.ok" ] || { echo "$t failed:"; cat "$dir/$i.out"; st=1; }
	done
	return "$st"
}
# gated NAME LIST CGO_ENABLED ARGS...: go test -json ARGS through skipgate.sh LIST; fails on go test's status or
# the gate's. Both build cgo-free, as the shipped binary is, so a package the tag changes nothing in has the same test binary in
# both; the public cut's tests, CI's unit step and make test build as go does by default. -count=1 on every test
# step: a cached pass is replayed when the test binary and the files it opened are unchanged, though a go build or
# go list it ran would now read a different tree (the header).
gated_unit() { GO="$GO" leaves_nothing ./scripts/gated-test.sh test/unit-skips.txt 0 -count=1 "${test_p[@]}" "$@"; }
gated_integration() { GO="$GO" leaves_nothing ./scripts/gated-test.sh test/integration-skips.txt 0 -count=1 "${test_p[@]}" -tags integration "$@"; }
# gated_tagged: the full gate's integration pass, over the packages whose tests the tag changes, in themselves or in what they
# import. The unit pass runs the same test binary of every other one; repeating them took 1859 of the pass's 5143 s
# (2026-12-24). No test runs fewer cases for it: the ones that sample do so with -shuffle, which neither pass has.
gated_tagged() {
	local plan
	local -a packages
	plan="$(GO="$GO" CGO_ENABLED=0 python3 -I ./scripts/tag-twins.py integration ./...)" || return 1
	mapfile -t packages < <(sed -n 's/^run //p' <<<"$plan")
	[ "${#packages[@]}" -gt 0 ] || { echo "precommit: scripts/tag-twins.py names no package the integration tag changes" >&2; return 1; }
	gated_integration "${packages[@]}"
}
# -timeout: the same explicit package alarm as gated-test.sh (see its header): internal/cli's tegotesthooks binary took 418 s in one
# gate and was killed at the 10-minute default in another while a busy host slowed every test in it.
hooks_test() { leaves_nothing "$GO" test -count=1 -timeout "${TEGO_TEST_TIMEOUT:-30m}" "${start[@]}" "${test_p[@]}" -tags tegotesthooks "$@"; }
# chrome_tests: the browser tests (scripts/chrome-tests.sh, which says what it runs and why). TEGO_PRECOMMIT_CHROME=full
# adds the matrix tests that take most of the time; the default leaves them out.
chrome_tests() {
	if [ "${TEGO_PRECOMMIT_CHROME:-smoke}" = full ]; then GO="$GO" leaves_nothing ./scripts/chrome-tests.sh --full; else GO="$GO" leaves_nothing ./scripts/chrome-tests.sh; fi
}
# check_fd: ADR 0023 A9 holds the baseline's total to the merge base with main (the gate runs
# locally); a checkout with no main branch checks everything but the total, and says so.
check_fd() {
	local base
	if base="$(git merge-base HEAD main 2>/dev/null)"; then
		GO="$GO" ./scripts/check-fd.sh --base "$base"
	else
		echo "check-fd: no main branch to take a merge base from; the baseline's total is not compared"
		GO="$GO" ./scripts/check-fd.sh
	fi
}

# The private layer, scripts/precommit-private.sh when the tree has it, defines add_private: more steps of the full gate.
[ ! -f scripts/precommit-private.sh ] || . scripts/precommit-private.sh

# add_full: the full gate's steps, in build-test's order. The two golangci-lint runs share a job (golangci-lint refuses a
# second instance while one holds its lock), as do rulecheck and its report. The script self-tests, two of which run
# golangci-lint (check-fd_test.sh and check-edgelint_test.sh), are a job of the tests phase: it starts when the lint
# job has ended.
add_full() {
	pc_add static gofmt "gofmt" step gofmt_clean
	pc_add static vet "go vet" step govet - ./...
	pc_add static vet-i "go vet -tags integration" step govet integration ./...
	pc_add static vet-os "go vet for Windows and macOS (scripts/vet-platforms.sh)" step vet_platforms
	pc_add static lint "golangci-lint" step lint_tagged ./...
	pc_add static lint "golangci-lint (the files the tags leave out)" step lint_untagged
	pc_add static spdx "check-spdx" step check_spdx
	pc_add static paths "check-paths (no path a Windows checkout cannot hold)" step check_paths
	pc_add static licenses "check-licenses" step check_licenses
	if command -v "$SHELLCHECK" >/dev/null; then
		pc_add static shellcheck "shellcheck" step shellcheck_all
	else
		pc_add static - "shellcheck" note "not installed (CI's scripts-and-workflows job runs it)"
	fi
	pc_add static skiplists "check-skiplists" step check_skiplists
	pc_add static exits "check-exits" step check_exits
	pc_add static fd "check-fd (ADR 0023 descriptor ownership)" step check_fd
	pc_add static rulecheck "rulecheck" step rulecheck
	pc_add static isocheck "isocheck (harnesses keep out of ~/.tego)" step isocheck
	pc_add static rulecheck "rulecheck -strict (report only)" report rulecheck_strict
	pc_add static deadcode "deadcode-report (ADR 0029 ratchet)" step deadcode_ratchet
	if command -v "$ACTIONLINT" >/dev/null; then
		pc_add static actionlint "actionlint" step actionlint_run
	else
		pc_add static - "actionlint" note "not installed (CI's scripts-and-workflows job runs it)"
	fi
	# Export tooling stays private; its tests must gate changes to the public transformation.
	if [ -f tools/oss/export.py ]; then
		pc_add static oss "public export self-tests" step leaves_nothing python3 -m unittest discover -s tools/oss -p 'test_*.py'
		# The public tree cut from this checkout compiles (go vet under the gate's tag sets and tegotesthooks; nothing
		# linked or run): a public file or test that uses a symbol only a private file defines fails here, not on the
		# public pull request (tools/oss/README.md).
		pc_add static oss "public tree compiles (tools/oss/public_build.py)" step python3 tools/oss/public_build.py
	fi

	pc_add tests scripts "script self-tests" step script_tests
	pc_add tests unit "unit tests (test/unit-skips.txt)" step gated_unit ./...
	# A job of its own since the tests that measured time count work instead (rulesview's InForce): until 2026-12-24 it ran after
	# the unit pass, in its job. precommit_test.sh holds this list to the directories with tegotesthooks test files.
	pc_add tests hooks "unit tests (-tags tegotesthooks)" step hooks_test ./cmd/tego/ ./internal/bpf/ ./internal/cli/ ./internal/contracts/ ./internal/doctor/ ./internal/platform/peer/ ./internal/platform/startphase/ ./internal/platform/sys/ ./internal/policy/entryfact/ ./internal/runtime/ ./internal/runtime/enforce/ ./internal/runtime/enforce/landlock/ ./internal/runtime/supervisor/ ./internal/selftest/
	pc_add integration integration "integration tests (test/integration-skips.txt)" step gated_tagged
	# The public cut tree (tools/oss/cut_test.py, unrestricted): its own job, beside the other tests when there is a
	# slot for it. Only where the export tooling is (the public tree has none).
	if [ -f tools/oss/cut_test.py ]; then
		pc_add integration osscut "public cut tree: build, vet, short tests (oss-cut-test)" step oss_cut_test
	fi
	# The browser tests, in their own job: beside the other tests when there are two jobs or more, one Chrome at once.
	chrome_bin="${TEGO_CHROME:-google-chrome}"
	if [ "${TEGO_PRECOMMIT_CHROME:-smoke}" = 0 ]; then
		pc_add integration - "chrome tests (-tags chrome)" notrun "turned off by TEGO_PRECOMMIT_CHROME=0"
	elif command -v "$chrome_bin" >/dev/null; then
		pc_add integration chrome "chrome tests (-tags chrome, ${TEGO_PRECOMMIT_CHROME:-smoke})" step chrome_tests
	else
		pc_add integration - "chrome tests (-tags chrome)" notrun "no $chrome_bin on PATH: the browser tests need it (TEGO_CHROME names another)"
	fi
	if ! declare -F add_private >/dev/null; then return; fi
	add_private
}

# add_scoped PLAN: the steps tools/affected's plan selects (mode scoped or docs). A build's test and run lines share
# one job, and the tegotesthooks lines the unit job, so no more test binaries run at once than in the full gate.
add_scoped() {
	local plan=$1 mode kind tags rest label
	local -a words run
	mode="$(sed -n 's/^mode //p' "$plan")"
	if [ "$mode" = scoped ]; then
		pc_add static gofmt "gofmt" step gofmt_clean
	fi
	while read -r kind tags rest; do
		read -ra words <<<"$rest"
		case "$kind" in
		vet) pc_add static "vet-$tags" "go vet [$tags] (${#words[@]} affected)" step govet "$tags" "${words[@]}" ;;
		lint)
			# The plan's lint line has no tags field: every word is a directory.
			words=("$tags" "${words[@]}")
			pc_add static lint "golangci-lint (${#words[@]} affected)" step lint_tagged "${words[@]}"
			pc_add static lint "golangci-lint, untagged files (${#words[@]} affected)" step lint_untagged "${words[@]}"
			;;
		shell)
			words=("$tags" "${words[@]}")
			if command -v "$SHELLCHECK" >/dev/null; then
				pc_add static shellcheck "shellcheck (changed scripts)" step shellcheck_files "${words[@]}"
			else
				pc_add static - "shellcheck" note "not installed (CI's scripts-and-workflows job runs it)"
			fi
			;;
		esac
	done <"$plan"
	pc_add static spdx "check-spdx" step check_spdx
	if [ "$mode" = scoped ]; then
		# A Go-only change can link a new third-party package (or a sub-licence of a linked module): no go.mod edit.
		pc_add static licenses "check-licenses" step check_licenses
		pc_add static skiplists "check-skiplists" step check_skiplists
		pc_add static exits "check-exits" step check_exits
		pc_add static fd "check-fd (ADR 0023 descriptor ownership)" step check_fd
	fi
	pc_add static rulecheck "rulecheck" step rulecheck
	[ "$mode" != scoped ] || pc_add static isocheck "isocheck (harnesses keep out of ~/.tego)" step isocheck
	while read -r kind tags rest; do
		run=()
		read -ra words <<<"$rest"
		if [ "$kind" = run ]; then
			run=(-run "${words[0]}")
			words=("${words[@]:1}")
		elif [ "$kind" != test ]; then
			continue
		fi
		label="${#words[@]} pkgs"
		[ "${#run[@]}" -eq 0 ] || label="$label, -run"
		case "$tags" in
		-) pc_add tests unit "unit tests ($label)" step gated_unit "${run[@]}" "${words[@]}" ;;
		tegotesthooks) pc_add tests unit "tegotesthooks tests ($label)" step hooks_test "${run[@]}" "${words[@]}" ;;
		integration) pc_add integration integration "integration tests ($label)" step gated_integration "${run[@]}" "${words[@]}" ;;
		esac
	done <"$plan"
}

mode=full
if [ -n "${TEGO_PRECOMMIT_SINCE:-}" ]; then
	# No plan (a base git does not know, a tools/affected that does not build) is never fewer checks: the full gate.
	if ! "$GO" run ./tools/affected -base "$TEGO_PRECOMMIT_SINCE" -plan >"$tmp/plan"; then
		echo "precommit: tools/affected found no plan for the change since $TEGO_PRECOMMIT_SINCE (above): running the full gate"
		echo "mode full" >"$tmp/plan"
	fi
	mode="$(sed -n 's/^mode //p' "$tmp/plan")"
	case "$mode" in
	full) echo "precommit: a global input changed, or there is no plan (above): running the full gate" ;;
	docs | scoped)
		echo "precommit: $mode mode since $TEGO_PRECOMMIT_SINCE: an in-between check, never a merge's gate"
		# shellcheck disable=SC2034 # read by the sourced runner
		PC_VERDICT="precommit: every selected step passed ($mode mode since $TEGO_PRECOMMIT_SINCE; not a merge gate)"
		;;
	*)
		echo "precommit: tools/affected printed no mode: running the full gate"
		mode=full
		;;
	esac
fi
# Built once, before the jobs that run it start side by side. Without it no step could say that it left nothing behind.
CGO_ENABLED=0 "$GO" build -o "$tmp/leftover" ./tools/leftover || { echo "precommit: tools/leftover does not build, so no test step can run" >&2; exit 1; }
CGO_ENABLED=0 "$GO" build -o "$tmp/testshard" ./tools/testshard || { echo "precommit: tools/testshard does not build, so no test step can run" >&2; exit 1; }
# A long package runs as several processes; the tests' files go to TEGO_TEST_TMPDIR when it is set (scripts/gated-test.sh says why).
start=(-exec "$tmp/testshard ${TEGO_TEST_TMPDIR:+-tmp $TEGO_TEST_TMPDIR }-table $PWD/test/shards.txt")
echo "precommit: $PC_JOBS job(s) at once"
if [ "$mode" = full ]; then add_full; else add_scoped "$tmp/plan"; fi
pc_run static
pc_run tests integration
pc_finish
