#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# regen.sh — regenerate every file in the tree that follows from the code, in one command, so that nobody
# updates an inventory, a hash, a count or a golden by hand.
#
# What the tree keeps in step with its code, and the step that rewrites it (each step is the guarding test's own
# update flag, so the code that rewrites a file is the code that checks it):
#   sites      the process-start rows' counts, the rows of starts that are gone, a skeleton row for a new start,
#              and the lint exclusion each needs (internal/platform/proc's sites*_test.go, .golangci.yml)
#   fd         tools/fdcheck's producers.txt, edges.txt and baseline.txt (never raised) and its F4 lists (lowered)
#   readers    the baseline reader counts (tools/rulecheck/baseline_readers.txt)
#   admission  the adoption admission call table
#   sleeps     the per-file count of time.Sleep in test files (tools/rulecheck/baseline_sleeps.txt): lowered, never raised
#   goldens    every golden file a test rewrites with -update (or a TEGO_UPDATE_* variable), found in the test files
#   skiplists  entries of the skip lists for a test, a package or a duplicate that is gone
#   deadcode   classifications the dead-code ratchet calls stale (needs the analyzer: about a minute)
#   nixhash    flake.nix's vendorHash against go.sum (nix/go.sum.sha256): never rewritten, since only a machine with Nix
#              can compute the hash; a go.sum that changed since is NEEDS A PERSON, with the commands
# A private layer, scripts/regen-private.sh when the tree has it, adds its own steps.
#
# What it never writes, because a person decides it: a start's relation to Arm and its sentence, the route of a
# new baseline reader, a new dead-code classification, a golden pinned to the bytes an earlier build wrote (its
# update flag says "pinned"), and any rise in the descriptor ratchet. Each is reported as NEEDS A PERSON, and the
# run ends by naming everything it could not do. Every REGEN line a step prints is a change to read in the diff.
#
# Usage: scripts/regen.sh [--check] [--allow-dirty] [--only STEP[,STEP]] [--skip STEP[,STEP]] [--list]
#   (none)         rewrite the files; refuses a tree with uncommitted changes to tracked files unless --allow-dirty,
#                  so that the regeneration is a diff of its own
#   --check        rewrite nothing: run every step on a copy of the tree (built with -trimpath, so that a copy in
#                  a new directory can reuse the build cache; the first run builds the test binaries afresh) and
#                  fail if any would change a file
#   --allow-dirty  run on a tree with uncommitted changes (the change the regeneration follows)
#   --only/--skip  run, or leave out, the named steps (--list names them)
# It is idempotent: a second run prints "unchanged" for every step. Run it under a load wrapper (a build and a
# test of several packages) on a loaded machine.
# Exit: 0 every step ran and there is nothing for a person (--check: nothing would change);
#       1 --check found a file that would change; 2 usage, a dirty tree, or a step failed to run;
#       3 the files are as current as a script can make them, and something is left for a person.
# The steps and the cleanup are called by name (run_step, the trap), which shellcheck does not follow.
# shellcheck disable=SC2329
set -uo pipefail

self=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
GO=${GO:-go}
check=0
allow_dirty=0
only=""
skip=""

usage() {
	sed -n '/^# Usage:/,/^# Exit:/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
	sed -n '/^# Exit:/,/^set /p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//' | tail -n +2
}

while [ $# -gt 0 ]; do
	case "$1" in
	--check) check=1 ;;
	--allow-dirty) allow_dirty=1 ;;
	--only) only="${2:-}"; shift ;;
	--skip) skip="${2:-}"; shift ;;
	--list) list=1 ;;
	-h | --help) usage; exit 0 ;;
	*) echo "regen: unknown argument: $1" >&2; usage >&2; exit 2 ;;
	esac
	shift
done

# Steps, in the order they run. A step is a name, a description and a function; the private layer adds more.
STEP_NAMES=()
STEP_DESC=()
STEP_FUNC=()
NOT_DONE=()
add_step() { STEP_NAMES+=("$1"); STEP_DESC+=("$2"); STEP_FUNC+=("$3"); }

# --- the tree the steps run on -------------------------------------------------------------------------------
scratch=""
cleanup() { [ -z "$scratch" ] || rm -rf "$scratch"; }
trap cleanup EXIT INT TERM
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tego-regen.XXXXXX") || { echo "regen: no scratch directory" >&2; exit 2; }

root=$self
if [ "$check" = 1 ] && [ "${list:-0}" != 1 ]; then
	# A copy of the working tree (tracked and untracked, not ignored) with a repository of its own, whose one
	# commit is the tree as it is: the steps' diffs are then against what the checkout holds now.
	root=$scratch/tree
	mkdir -p "$root"
	# The copy sits in a new directory each time: -trimpath keeps the build cache's keys the same wherever it is.
	export GOFLAGS="${GOFLAGS:+$GOFLAGS }-trimpath"
	(cd "$self" && git ls-files -z -c -o --exclude-standard | tar --null -T - -cf -) | tar -x -C "$root" || exit 2
	(cd "$root" && git init -q && git add -A &&
		git -c user.name=regen -c user.email=regen@localhost commit -q -m tree) || { echo "regen: cannot copy the tree" >&2; exit 2; }
elif [ "$allow_dirty" = 0 ] && [ "${list:-0}" != 1 ]; then
	if [ -n "$(git -C "$root" status --porcelain --untracked-files=no)" ]; then
		echo "regen: the tree has uncommitted changes to tracked files; commit them (the regeneration then is a diff of its own) or pass --allow-dirty:" >&2
		git -C "$root" status --short --untracked-files=no | head -10 >&2
		exit 2
	fi
fi
cd "$root" || exit 2

# --- bookkeeping: what a step changed ----------------------------------------------------------------------------
snapshot() {
	git ls-files -z -c -o --exclude-standard | xargs -0 -r -P4 sha256sum 2>/dev/null | LC_ALL=C sort -k2
}
# numstat: "added removed path" per file changed against HEAD, binary files as 0 0.
numstat() {
	git diff --numstat HEAD 2>/dev/null | awk '{a=$1; d=$2; if (a=="-") a=0; if (d=="-") d=0; print a, d, $3}' | LC_ALL=C sort -k3
}

RESULTS=()
NEEDS=()
FAILED=()
changed_any=0

# run_step NAME DESC FUNC: run FUNC (which prints its output), then say what changed.
run_step() {
	local name=$1 func=$3 out rc=0 files lines
	snapshot >"$scratch/before.snap"
	numstat >"$scratch/before.num"
	out=$scratch/step.out
	"$func" >"$out" 2>&1 || rc=$?
	snapshot >"$scratch/after.snap"
	numstat >"$scratch/after.num"
	files=$(diff "$scratch/before.snap" "$scratch/after.snap" | sed -n 's/^[<>] [0-9a-f]\{64\}  *//p' | LC_ALL=C sort -u)
	lines=0
	local f a1 d1 a0 d0
	while IFS= read -r f; do
		[ -n "$f" ] || continue
		read -r a0 d0 < <(awk -v p="$f" '$3==p {print $1, $2}' "$scratch/before.num" | head -1)
		read -r a1 d1 < <(awk -v p="$f" '$3==p {print $1, $2}' "$scratch/after.num" | head -1)
		a0=${a0:-0} d0=${d0:-0} a1=${a1:-0} d1=${d1:-0}
		local d=$(( (a1 > a0 ? a1 - a0 : a0 - a1) + (d1 > d0 ? d1 - d0 : d0 - d1) ))
		if [ "$d" -eq 0 ]; then
			# an untracked or new file has no numstat; a file edited back and forth, no delta
			d=$(grep -c '' "$f" 2>/dev/null || echo 1)
			[ "$d" -gt 0 ] || d=1
		fi
		lines=$((lines + d))
	done <<<"$files"
	if [ "$rc" -ne 0 ] && [ "$rc" -ne 3 ]; then
		RESULTS+=("$name: FAILED (exit $rc)")
		FAILED+=("$name")
		sed 's/^/    /' "$out" | tail -25
	elif [ -z "$files" ]; then
		RESULTS+=("$name: unchanged")
	else
		changed_any=1
		RESULTS+=("$name: updated: $lines lines in $(grep -c '' <<<"$files") file(s): $(tr '\n' ' ' <<<"$files" | cut -c1-200)")
	fi
	# What a person must read or do, and the changes worth reading in the diff.
	local line shown=0 named=0
	while IFS= read -r line; do
		case "$line" in
		*"REGEN: NEEDS A PERSON"*) NEEDS+=("$name: ${line#*REGEN: NEEDS A PERSON: }"); named=1 ;;
		*"REGEN:"*)
			shown=$((shown + 1))
			[ "$shown" -gt 12 ] || echo "    ${line#*REGEN: }"
			;;
		esac
	done <"$out"
	[ "$shown" -le 12 ] || echo "    ... and $((shown - 12)) more REGEN lines"
	[ "$rc" -ne 3 ] || [ "$named" = 1 ] || NEEDS+=("$name: the step left something for a person (exit 3); its output says what")
	echo "regen: ${RESULTS[${#RESULTS[@]} - 1]}"
}

# --- finding the go test an update flag belongs to -----------------------------------------------------------
# Packages and tests are found in the test files by the flag they define, so no test is named here.
flag_run() { # FLAG: go test -v the one test (or the tests) whose body reads the flag, in each package defining it
	local flag=$1 dir flags env pattern found=0
	while IFS=$'\t' read -r dir flags env pattern; do
		[ -n "$dir" ] || continue
		found=1
		[ "$flags" != - ] || flags=""
		[ "$env" != - ] || env=""
		# shellcheck disable=SC2086 # flags is a list of words
		env ${env:+$env} "$GO" test -count=1 -v -run "$pattern" "./$dir" $flags || return $?
	done < <(python3 -I "$root/scripts/regen-goldens.py" "$root" --flag "$flag")
	[ "$found" = 1 ] || echo "regen: no test defines -$flag in this tree"
}
DEDICATED=""
flag_step() { # NAME FLAG DESC: a step that runs a dedicated update flag where the tree defines it
	local name=$1 flag=$2
	eval "step_$name() { flag_run $flag; }"
	add_step "$name" "$3" "step_$name"
	DEDICATED="$DEDICATED $flag"
}

step_goldens() {
	local dir flags env pattern ran=0 status=0 dedicated
	read -ra dedicated <<<"$DEDICATED"
	while IFS=$'\t' read -r dir flags env pattern; do
		case "$dir" in
		SKIPPED) echo "REGEN: not run ($env): $flags"; continue ;;
		PINNED) echo "REGEN: pinned, left to a person: $flags in $env"; continue ;;
		"") continue ;;
		esac
		ran=$((ran + 1))
		[ "$flags" != - ] || flags=""
		[ "$env" != - ] || env=""
		# shellcheck disable=SC2086
		env ${env:+$env} "$GO" test -count=1 -run "$pattern" "./$dir" $flags >"$scratch/golden.out" 2>&1 ||
			{ echo "REGEN: NEEDS A PERSON: $dir: the golden update's test run failed ($(grep -m1 -E '^(--- FAIL|FAIL|panic)' "$scratch/golden.out" | cut -c1-100))"; status=3; }
	done < <(python3 -I "$root/scripts/regen-goldens.py" "$root" "${dedicated[@]}")
	echo "regen: golden updates run in $ran package(s)"
	return "$status"
}
step_skiplists() { python3 -I "$root/scripts/regen-skiplists.py" "$root"; }
step_fd() {
	[ -f tools/fdcheck/main.go ] || { echo "regen: no tools/fdcheck in this tree"; return 0; }
	"$GO" run ./tools/fdcheck -regen .
}
step_deadcode() {
	[ -f scripts/deadcode-report.sh ] && [ -f tools/deadcode-allow.txt ] || { echo "regen: no dead-code ratchet in this tree"; return 0; }
	local out=$scratch/deadcode status=0 name
	rm -rf "$out"
	scripts/deadcode-report.sh -o "$out" >"$scratch/deadcode.log" 2>&1 || status=$?
	if [ ! -f "$out/report.md" ]; then
		echo "REGEN: NEEDS A PERSON: the dead-code analysis produced no report (exit $status); see scripts/deadcode-report.sh"
		return 3
	fi
	# A classification no profile finds is stale: remove its line. An unclassified function needs a class and a reason.
	while IFS= read -r name; do
		[ -n "$name" ] || continue
		awk -F'\t' -v n="$name" '$1 != n' tools/deadcode-allow.txt >"$scratch/allow.new" && cat "$scratch/allow.new" >tools/deadcode-allow.txt
		echo "REGEN: dead-code classification removed (no profile finds it): $name"
	done < <(sed -n 's/^- stale \([^:]*\): .*/\1/p' "$out/report.md")
	status=0
	while IFS= read -r name; do
		[ -n "$name" ] || continue
		echo "REGEN: NEEDS A PERSON: unclassified unreachable function, give it a class and a reason in tools/deadcode-allow.txt: $name"
		status=3
	done < <(sed -n 's/^- unclassified \(.*\)$/\1/p' "$out/report.md")
	return "$status"
}

# The flake's vendorHash is a hash of the modules go.sum names (nix/package.nix: proxyVendor), and neither this host nor CI
# has Nix. nix/go.sum.sha256 holds the sha256sum of the go.sum the hash was computed for; a go.sum that differs means the
# hash is stale and the flake would stop with a "hash mismatch" on the first NixOS machine that builds it.
step_nixhash() {
	[ -f flake.nix ] && [ -f go.sum ] || { echo "regen: no flake in this tree"; return 0; }
	local have want
	have=$(sha256sum go.sum | cut -d' ' -f1)
	want=$(cut -d' ' -f1 nix/go.sum.sha256 2>/dev/null || true)
	[ "$want" != "$have" ] || { echo "regen: flake.nix's vendorHash was computed for this go.sum"; return 0; }
	echo "REGEN: NEEDS A PERSON: go.sum changed since flake.nix's vendorHash was computed (nix/go.sum.sha256 does not match it), so the flake's build stops with a hash mismatch. Nothing here can compute the hash (no Nix): on any NixOS machine, or one with Nix, in this tree: 1. in flake.nix put lib.fakeHash in place of the vendorHash string; 2. run: nix build .#tego 2>&1 | grep 'got:'  and put the hash it prints back as vendorHash; 3. run: sha256sum go.sum > nix/go.sum.sha256 ; commit flake.nix and nix/go.sum.sha256"
	return 3
}

# What a script cannot do. A step's own lines add to it; the private layer adds its own.
NOT_DONE+=("anything that needs root or a guest (the integration-tagged suites and their goldens)")
NOT_DONE+=("the flake's vendorHash (it needs Nix: nixhash says when it is stale)")

flag_step sites update-sites "process-start rows and lint exclusions"
add_step fd "descriptor ownership files" step_fd
flag_step readers update-readers "baseline reader counts"
flag_step admission update-admission "adoption admission call table"
flag_step sleeps update-sleeps "time.Sleep counts in test files (lowered, never raised)"
add_step goldens "golden files" step_goldens
add_step skiplists "stale skip-list entries" step_skiplists
add_step deadcode "stale dead-code classifications" step_deadcode
add_step nixhash "the flake's vendorHash against go.sum" step_nixhash

# A private layer: more steps (each a flag_step) and more not-done notes.
# shellcheck disable=SC1091
[ ! -f "$self/scripts/regen-private.sh" ] || . "$self/scripts/regen-private.sh"

wanted() { # NAME: is the step selected
	local n=$1
	[ -z "$only" ] || case ",$only," in *",$n,"*) ;; *) return 1 ;; esac
	case ",$skip," in *",$n,"*) return 1 ;; esac
	return 0
}

if [ "${list:-0}" = 1 ]; then
	for i in "${!STEP_NAMES[@]}"; do printf '%-10s %s\n' "${STEP_NAMES[$i]}" "${STEP_DESC[$i]}"; done
	exit 0
fi

command -v python3 >/dev/null || { echo "regen: python3 is needed" >&2; exit 2; }
for i in "${!STEP_NAMES[@]}"; do
	wanted "${STEP_NAMES[$i]}" || continue
	run_step "${STEP_NAMES[$i]}" "${STEP_DESC[$i]}" "${STEP_FUNC[$i]}"
done

echo
echo "regen: summary"
for r in "${RESULTS[@]}"; do echo "  $r"; done
if [ "${#NEEDS[@]}" -gt 0 ]; then
	echo "regen: NEEDS A PERSON:"
	for n in "${NEEDS[@]}"; do echo "  - $n"; done
fi
echo "regen: not done by this script:"
for n in "${NOT_DONE[@]}"; do echo "  - $n"; done

if [ "${#FAILED[@]}" -gt 0 ]; then
	echo "regen: steps that could not run: ${FAILED[*]}" >&2
	exit 2
fi
if [ "$check" = 1 ]; then
	if [ "$changed_any" = 1 ]; then
		echo "regen: --check: the tree is behind its code: run scripts/regen.sh (not --check) and commit what it writes" >&2
		exit 1
	fi
	[ "${#NEEDS[@]}" -eq 0 ] || exit 3
	echo "regen: --check: every derived file is current"
	exit 0
fi
[ "${#NEEDS[@]}" -eq 0 ] || exit 3
exit 0
