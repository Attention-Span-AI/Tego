#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# ready.sh — `make ready`: every check a branch owes before it is handed over, in one command, with one table.
#
# Why it exists: a merge that passed its own package's tests kept failing the gate on checks that read the whole tree
# (an unlisted skip, a stale golden, a manifest line, a helper another package's tagged tests call). Each was a check
# the builder had to remember. This runs them all, the quick ones first, and says which failed.
#
# What runs, in three phases (the runner is scripts/precommit-runner.sh's):
#   static       gofmt, check-spdx, check-paths, check-skiplists, check-exits, check-fd, check-licenses, rulecheck,
#                isocheck, go build, go vet over the WHOLE tree for the default, integration,
#                tegotesthooks and chrome tag sets, vet for Windows and macOS, both golangci-lint forms, shellcheck,
#                regen.sh --check, the public cut's compile check (tools/oss/public_build.py) and its unit tests.
#   tests        the tests that read the whole tree (./tools/..., ./scripts/, internal/selfbin, pkg/spec/record,
#                internal/ledger),
#                the packages the change reaches, and the tegotesthooks packages with no TEGO_TEST_* variable set.
#                Each runs through scripts/gated-test.sh, so a skip no list allows is reported as UNLISTED.
#   integration  the unprivileged integration tests of the packages the change reaches and test/conformance, through
#                the integration skip list, and the public cut tree's own tests (oss-cut-test.sh) when a page, an
#                entry of changes/, a list, a template or tools/oss changed (always with FULL=1).
# The tree-wide checks always run, precommit_test.sh among them (it holds the gate's hook lists to the tree). Only the
# package-scoped ones (golangci-lint, the unit, hooks and integration tests, the other script self-tests) follow the
# change: tools/affected, the plan `make precommit-affected` uses, names the packages
# the change since BASE reaches, and says "full" when it touched an input every package depends on (go.mod, scripts/,
# tools/, internal/testutil/, the skip lists ...). Then every package runs, as with FULL=1.
#
# Every check runs even when an earlier one failed. A check prints its line when it ends, in the order below; the
# table at the end names each check's result, seconds and log. Logs and the plan are kept in $READY_OUT.
#
# Usage: scripts/ready.sh          (from anywhere in the checkout; `make ready`)
#        scripts/ready.sh --run-self-tests TEST.sh...    (what the script-test step runs; not for people)
# Environment:
#   BASE          the revision the change is counted from; default: git config ready.base, else the remote's default
#                 branch (origin/HEAD), else a local main or master. The change is the tree against its merge base
#                 with BASE, uncommitted and untracked files included.
#   FULL=1        every package and every check, the public cut tree's tests and the BPF object check included.
#   HEAVY         a command that runs each check under a load limit (words, e.g. a wrapper script); empty runs them
#                 directly.
#   GO, GOLANGCI_LINT, SHELLCHECK  the tools (go, golangci-lint, shellcheck).
#   READY_JOBS    checks at once within a phase (2). READY_P: go test -p (2). READY_PHASES: the phases to run
#                 ("static tests integration"). READY_OUT: the folder for logs (bin/ready/<time>).
# The checks run in a scratch HOME with TEGO_CONFIG and the TEGO_TEST_* variables pointed into it, as the tests expect;
# Go's caches stay where they were. The integration step and the cut tree's tests run as the gate runs them: the real
# HOME and none of those variables (their tests isolate themselves; tools/isocheck holds that), and no GO variable.
# Exit: 0 when every check passed; 1 when one failed; 2 on a bad setting; 3 when a check could not run (its tool is
# missing): the verdict then says so and is not a pass.
set -uo pipefail

if [ "${1:-}" = --run-self-tests ]; then
	shift
	export PYTHONDONTWRITEBYTECODE=1
	st=0 log="$(mktemp "${TMPDIR:-/tmp}/ready-selftest.XXXXXX")" || exit 1
	for t in "$@"; do
		# A test that runs golangci-lint gets READY_LINT_TMP as its temporary folder (the lint lock lives there); the
		# others keep the caller's, since some print paths under it and wrap at 90 columns (install_test.sh).
		tmp="${TMPDIR:-/tmp}"
		if grep -q golangci-lint "$t"; then tmp="${READY_LINT_TMP:-$tmp}"; fi
		TMPDIR="$tmp" "./$t" >"$log" 2>&1 || { echo "$t failed:"; cat "$log"; st=1; }
	done
	rm -f "$log"
	exit "$st"
fi

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
GO="${GO:-go}"
export GO
export GOLANGCI_LINT="${GOLANGCI_LINT:-golangci-lint}"
export SHELLCHECK="${SHELLCHECK:-shellcheck}"
read -ra heavy <<<"${HEAVY:-}"
p="${READY_P:-2}"
phases="${READY_PHASES:-static tests integration}"
PC_JOBS="${READY_JOBS:-2}"
for n in "$p" "$PC_JOBS"; do
	case "$n" in '' | *[!0-9]* | 0) echo "ready: READY_JOBS and READY_P must be positive integers, not '$n'" >&2; exit 2 ;; esac
done
for ph in $phases; do
	case "$ph" in static | tests | integration) ;; *) echo "ready: READY_PHASES names '$ph': static, tests and integration only" >&2; exit 2 ;; esac
done

# The base the change is counted from.
base="${BASE:-}"
[ -n "$base" ] || base="$(git config --get ready.base 2>/dev/null || true)"
if [ -z "$base" ]; then
	for r in origin/HEAD main master; do
		if git rev-parse -q --verify "$r^{commit}" >/dev/null; then base=$r; break; fi
	done
fi
if [ -z "$base" ] || ! git rev-parse -q --verify "$base^{commit}" >/dev/null; then
	echo "ready: no base revision (BASE='${base}'): set BASE=<revision> or git config ready.base <revision>" >&2
	exit 2
fi
mb="$(git merge-base HEAD "$base")" || { echo "ready: HEAD and $base have no common ancestor" >&2; exit 2; }
# changed: the files the change touches since the merge base, committed or not, deleted ones included.
changed() { { git diff --name-only "$mb"; git ls-files --others --exclude-standard; } | sort -u; }
changed_files="$(changed)"

real_home="$HOME"
out="${READY_OUT:-bin/ready/$(date +%Y%m%d-%H%M%S)-$$}"
mkdir -p "$out" || exit 2
out="$(cd "$out" && pwd)"
# The runner reads a step as finished when its result file exists: a folder with an earlier run's results would
# report them as this run's.
if [ -n "$(ls -A "$out")" ]; then echo "ready: READY_OUT=$out is not empty: give a new folder" >&2; exit 2; fi
scratch="$(mktemp -d "${TMPDIR:-/tmp}/tego-ready.XXXXXX")" || exit 2
# shellcheck source=scripts/precommit-runner.sh
. ./scripts/precommit-runner.sh
# lint_tmp: the temporary folder of the lint steps, and of the script self-tests that run golangci-lint (it keeps its
# lock file there). Only those: a test that prints paths under its temporary folder wraps them at 90 columns
# (install_test.sh), and this folder's name adds ten characters to the caller's.
lint_tmp="$(mktemp -d "${TMPDIR:-/tmp}/rl.XXXXXX")" || exit 2
trap 'pc_stop; rm -rf "$scratch" "$lint_tmp"' EXIT
trap 'exit 130' INT TERM
# shellcheck disable=SC2034 # read by the sourced runner
PC_TMP="$out" PC_LABEL=ready PC_FIRST=lint

# The scratch home. Go's caches are read from the real one first: with HOME moved they would start empty.
GOCACHE="$("$GO" env GOCACHE 2>/dev/null)" GOMODCACHE="$("$GO" env GOMODCACHE 2>/dev/null)"
export GOCACHE GOMODCACHE
export GOLANGCI_LINT_CACHE="${GOLANGCI_LINT_CACHE:-${XDG_CACHE_HOME:-$real_home/.cache}/golangci-lint}"
mkdir -p "$scratch/home" "$scratch/own"
export HOME="$scratch/home" TEGO_CONFIG="$scratch/tego.yaml" TEGO_TEST_CHAIN_ANCHOR="$scratch/chain.log" TEGO_TEST_OWN_LOG_HOME="$scratch/own"
export XDG_CONFIG_HOME="$HOME/.config" XDG_CACHE_HOME="$HOME/.cache" XDG_DATA_HOME="$HOME/.local/share" XDG_STATE_HOME="$HOME/.local/state"
# The words that run a command as the gate does: the real home, none of the isolation variables, no GO path (an
# absolute GO leaks into the tests that run `go` and mismatches the toolchain).
gate_env=(env -u TEGO_CONFIG -u TEGO_TEST_CHAIN_ANCHOR -u TEGO_TEST_OWN_LOG_HOME -u GOFLAGS -u GOCACHE -u GOMODCACHE -u GO
	-u XDG_CONFIG_HOME -u XDG_CACHE_HOME -u XDG_DATA_HOME -u XDG_STATE_HOME "HOME=$real_home")
# The words that run a test binary with no TEGO_TEST_* variable: the package's own TestMain must isolate it.
bare_env=(env -u TEGO_CONFIG -u TEGO_TEST_CHAIN_ANCHOR -u TEGO_TEST_OWN_LOG_HOME)

# The plan: which packages the change reaches. No plan is never fewer checks (as scripts/precommit.sh does).
mode=full reason=
if [ "${FULL:-0}" = 1 ]; then
	reason="FULL=1"
elif "${heavy[@]}" "$GO" run ./tools/affected -base "$base" -plan >"$out/plan" 2>"$out/affected.txt"; then
	mode="$(sed -n 's/^mode //p' "$out/plan")"
	case "$mode" in
	docs | scoped) ;;
	full) reason="$(sed -n 's/^reason //p' "$out/plan" | head -n 3 | paste -sd';' -)" ;;
	*) mode=full reason="tools/affected printed no mode" ;;
	esac
else
	reason="tools/affected found no plan (see $out/affected.txt)"
fi
cgo="$("$GO" env CGO_ENABLED 2>/dev/null)"
cgo="${cgo:-0}"
plan_lines=()
[ "$mode" = full ] || mapfile -t plan_lines <"$out/plan"

echo "ready: mode $mode since $base (merge base ${mb:0:12}${reason:+; $reason}); $PC_JOBS job(s) at once; logs in $out"

on() { case " $phases " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
# step PHASE JOB NAME COMMAND...: a check that must pass. The checks of one JOB run one after another.
step() {
	local phase=$1 job=$2 name=$3
	shift 3
	on "$phase" || return 0
	pc_add "$phase" "$job" "$name" step "${heavy[@]}" "$@"
}
# skipped PHASE NAME WHY: a check this run leaves out, with the reason, in the table. missing PHASE NAME WHY: a check
# whose tool is not there; the verdict is then not a pass.
skipped() { ! on "$1" || pc_add "$1" - "$2" note "$3"; }
missing() { ! on "$1" || pc_add "$1" - "$2" notrun "$3"; }

# label ARGS: how many packages a go test argument list names ("-run RE" first, when the plan selects single tests).
label() {
	if [ "${1:-}" = -run ]; then echo "$(($# - 2)) pkgs, single tests"; elif [ "$*" = ./... ]; then echo ./...; else echo "$# pkgs"; fi
}
# plan_words KIND: the words after KIND on the plan's lines of that kind (lint, shell).
plan_words() { printf '%s\n' "${plan_lines[@]}" | sed -n "s/^$1 //p"; }
# each_plan_line TAGS CALLBACK: calls CALLBACK with the go test arguments of each plan line for that build.
each_plan_line() {
	local want=$1 cb=$2 line kind tags rest
	local -a w
	for line in "${plan_lines[@]}"; do
		read -r kind tags rest <<<"$line"
		[ "$tags" = "$want" ] || continue
		read -ra w <<<"$rest"
		case "$kind" in
		test) "$cb" "${w[@]}" ;;
		run) "$cb" -run "${w[0]}" "${w[@]:1}" ;;
		esac
	done
}
unit_step() { step tests unit "unit tests: $(label "$@")" ./scripts/gated-test.sh test/unit-skips.txt "$cgo" -count=1 -p "$p" "$@"; }
hooks_step() { step tests unit "tegotesthooks tests, no TEGO_TEST_*: $(label "$@")" "${bare_env[@]}" "$GO" test -count=1 -timeout 40m -p "$p" -tags tegotesthooks "$@"; }
integ_step() {
	step integration integ "integration tests: $(label "$@")" "${gate_env[@]}" ./scripts/gated-test.sh test/integration-skips.txt 0 -count=1 -p "$p" -tags integration "$@"
}

# ---- static: the quick checks first ----
step static fast gofmt ./scripts/gofmt-clean.sh
step static fast check-spdx ./scripts/check-spdx.sh
step static fast check-paths python3 -I ./scripts/check-paths.py
step static fast check-skiplists ./scripts/check-skiplists.sh
step static fast check-exits ./scripts/check-exits.sh
step static tree check-fd ./scripts/check-fd.sh --base "$mb"
step static tree rulecheck "$GO" run ./tools/rulecheck
step static tree isocheck "$GO" run ./tools/isocheck
step static tree check-licenses ./scripts/check-licenses.sh
step static tree "go build" "$GO" build ./...
step static vet "go vet" "$GO" vet ./...
step static vet-i "go vet -tags integration" "$GO" vet -tags integration ./...
step static vet-h "go vet -tags tegotesthooks" "$GO" vet -tags tegotesthooks ./...
step static vet-c "go vet -tags chrome" "$GO" vet -tags chrome ./...
step static vet-os "go vet for Windows and macOS" ./scripts/vet-platforms.sh

if ! command -v "$GOLANGCI_LINT" >/dev/null; then
	missing static golangci-lint "no $GOLANGCI_LINT on PATH (GOLANGCI_LINT names another)"
else
	lint_dirs=(./...)
	if [ "$mode" != full ]; then
		read -ra lint_dirs <<<"$(plan_words lint)"
	fi
	if [ "${#lint_dirs[@]}" -eq 0 ]; then
		skipped static golangci-lint "skipped: the change reaches no Go package"
	else
		# golangci-lint refuses to start while another instance holds its lock file in the temporary folder (another
		# run of this script, another person's lint); its own folder keeps this run's lint away from those. The script
		# self-tests below run it too (check-fd_test.sh, check-edgelint_test.sh), so they share the job and the folder.
		step static lint "golangci-lint: $(label "${lint_dirs[@]}")" env "TMPDIR=$lint_tmp" "$GOLANGCI_LINT" run --config .golangci.yml "${lint_dirs[@]}"
		step static lint "golangci-lint, files the tags leave out: $(label "${lint_dirs[@]}")" env "TMPDIR=$lint_tmp" ./scripts/lint-untagged.sh "${lint_dirs[@]}"
	fi
fi

if ! command -v "$SHELLCHECK" >/dev/null; then
	skipped static shellcheck "not installed (SHELLCHECK names another)"
elif [ "$mode" = full ]; then
	# shellcheck disable=SC2016 # $SHELLCHECK is expanded by the inner shell
	step static shell shellcheck bash -c '{ ./scripts/tree-files.sh | grep -zE "\.sh\$"; printf ".githooks/pre-commit\0"; } | xargs -0 "$SHELLCHECK" -e SC1091'
else
	read -ra shell_files <<<"$(plan_words shell)"
	if [ "${#shell_files[@]}" -gt 0 ]; then
		step static shell shellcheck "$SHELLCHECK" -e SC1091 "${shell_files[@]}"
	else
		skipped static shellcheck "skipped: no shell script changed"
	fi
fi

step static regen "regen.sh --check" ./scripts/regen.sh --check
if [ -f tools/oss/public_build.py ]; then
	step static oss "public tree compiles (public_build.py)" python3 tools/oss/public_build.py
	step static oss "public tree compiles, the other edition" python3 tools/oss/public_build.py --edition other
	step static oss "public export self-tests" python3 -m unittest discover -s tools/oss -p 'test_*.py'
else
	skipped static "public tree compiles" "not in this tree"
fi

# The script self-tests: all of them when everything runs, else the ones beside a changed script.
self_tests=()
if [ "$mode" = full ]; then
	mapfile -t self_tests < <(./scripts/tree-files.sh | tr '\0' '\n' | grep '_test\.sh$' | grep -v '^archive/')
else
	while read -r f; do
		case "$f" in
		*_test.sh) [ ! -f "$f" ] || self_tests+=("$f") ;;
		*.sh) [ ! -f "${f%.sh}_test.sh" ] || self_tests+=("${f%.sh}_test.sh") ;;
		esac
	done <<<"$changed_files"
	# precommit_test.sh also holds the gate's lists to the tree, whatever changed: a package that gains test files only
	# -tags tegotesthooks compiles must be in both hook lists (precommit.sh's and CI's), or the gate never runs them.
	if [ -f scripts/precommit_test.sh ] && ! printf '%s\n' "${self_tests[@]}" | grep -qx scripts/precommit_test.sh; then
		self_tests+=(scripts/precommit_test.sh)
	fi
fi
if [ "${#self_tests[@]}" -gt 0 ]; then
	step static lint "script self-tests (${#self_tests[@]})" env "READY_LINT_TMP=$lint_tmp" ./scripts/ready.sh --run-self-tests "${self_tests[@]}"
else
	skipped static "script self-tests" "skipped: no shell script or its test changed"
fi

# ---- tests: the tests that read the whole tree, then the packages the change reaches ----
step tests unit "unit tests: ./tools/..." ./scripts/gated-test.sh test/unit-skips.txt "$cgo" -count=1 -p "$p" ./tools/...
# The gate's own scripts' Go tests (the skip lists, the flaky list, the derived tables' merge): they read the tree.
step tests unit "unit tests: ./scripts/" ./scripts/gated-test.sh test/unit-skips.txt "$cgo" -count=1 -p "$p" ./scripts/
step tests unit "unit tests: selfbin, spec/record, ledger" ./scripts/gated-test.sh test/unit-skips.txt "$cgo" -count=1 -p "$p" \
	./internal/selfbin/ ./pkg/spec/record/ ./internal/ledger/
if [ "$mode" = full ]; then
	unit_step ./...
	hooks_pkgs="$(sed -n 's/.*pc_add tests hooks "unit tests (-tags tegotesthooks)" step hooks_test //p' scripts/precommit.sh)"
	if [ -z "$hooks_pkgs" ]; then
		step tests unit "tegotesthooks tests" bash -c 'echo "the hooks_test line of scripts/precommit.sh was not found"; exit 1'
	else
		read -ra hooks_list <<<"$hooks_pkgs"
		hooks_step "${hooks_list[@]}"
	fi
else
	each_plan_line - unit_step
	each_plan_line tegotesthooks hooks_step
fi

# ---- integration ----
if [ "$mode" = full ]; then
	integ_step ./...
else
	each_plan_line integration integ_step
	integ_step ./test/conformance/
fi
osscut=0
[ "${FULL:-0}" = 1 ] && osscut=1
# changes/: the public CHANGELOG the cut tree's tests read is made from its entries, so an entry is a page's text.
grep -qE '^(docs/|changes/|tools/oss/|test/.*\.txt$)|\.md$|templates?/|\.tmpl$|\.html$' <<<"$changed_files" && osscut=1
if [ ! -f scripts/oss-cut-test.sh ] || [ ! -f tools/oss/cut_test.py ]; then
	skipped integration "public cut tree tests" "not in this tree"
elif [ "$osscut" = 1 ]; then
	# In the integration tests' job, so after them and never beside them: each is a whole test run, and side by side
	# on a busy machine a slow package of the cut tree passed go test's ten-minute limit.
	step integration integ "public cut tree tests (oss-cut-test.sh)" "${gate_env[@]}" ./scripts/oss-cut-test.sh --discard-tree --jobs 3 --timeout 2700
	step integration integ "public cut tree tests, the other edition" "${gate_env[@]}" ./scripts/oss-cut-test.sh --edition other --edition-tests --discard-tree --jobs 3 --timeout 2700
else
	skipped integration "public cut tree tests" "skipped: no page, changes/ entry, list, template or tools/oss file changed (FULL=1 runs it)"
fi

# print_table: one line per check: result, name, seconds, log.
print_table() {
	local i rc dur st
	printf '\n%-7s %-58s %7s  %s\n' RESULT CHECK SECONDS LOG
	for i in "${!pc_name[@]}"; do
		case "${pc_kind[$i]}" in
		note) printf '%-7s %-58s %7s  %s\n' skip "${pc_name[$i]}" - "${pc_cmd[$i]}"; continue ;;
		notrun) printf '%-7s %-58s %7s  %s\n' NOT-RUN "${pc_name[$i]}" - "${pc_cmd[$i]}"; continue ;;
		esac
		rc=none dur=-
		[ -s "$out/$i.rc" ] && read -r rc dur <"$out/$i.rc"
		case "$rc" in 0) st=pass ;; none) st=KILLED ;; *) st=FAIL ;; esac
		printf '%-7s %-58s %7s  %s\n' "$st" "${pc_name[$i]}" "$dur" "$out/$i.out"
	done
}

PC_VERDICT="ready: every check passed (mode $mode since $base)"
for ph in static tests integration; do
	! on "$ph" || pc_run "$ph"
done
print_table | tee "$out/summary.txt"
pc_finish
