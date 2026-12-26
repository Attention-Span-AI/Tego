#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# check-skiplists.sh — the lists scripts/skipgate.sh reads name tests that exist, once each.
#
# Why it exists: an allowlist entry for a test that was renamed or deleted allows nothing and says nothing.
#
# It checks, for test/unit-skips.txt, test/integration-skips.txt:
#   - every entry is "<package> <test> [row=ROW] # <reason>", the package a directory of this module and the test's top-level
#     name a `func TestX(` in one of that directory's _test.go files (TestX/* and TestX/case name its subtests);
#   - no list names one test twice.
#
# It reads the test files too, for the skips no list names yet (tools/rootskips: a test that skips, or may skip, for
# want of root, in the unprivileged unit build and in the integration build). Each must be allowed by the step's list,
# by scripts/skipgate.sh's own rule (the candidates go to it as a stream of skip results). Without it a new needs-root test that skips and is listed nowhere passed
# this check and failed only the full gate, half an hour later (gates 23 and 28). It needs go and jq.
# A pass is not "no unlisted needs-root skip exists": the tool's doc comment (tools/rootskips/main.go) says which
# shapes it reads, which it reads loosely (a candidate where it cannot tell) and which it cannot see at all.
#
# It also checks the tests the workflows name: every alternative of a `-test.run '...'` pattern in
# .github/workflows/*.yml must match a `func` in some _test.go file, and so must every name a `for t in ...; do`
# loop there greps for as `--- PASS: $t`. A pattern that matches nothing is not an error to go test, and the
# loop then fails the job on every run (or a renamed test leaves a gate that checks nothing).
#
# Usage: scripts/check-skiplists.sh   (from anywhere in the checkout)
# Exit: 0 when every list holds; 1 when one does not; 2 when a list is missing.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
module="$(sed -n 's/^module //p' go.mod)"
lists=(test/unit-skips.txt test/integration-skips.txt)
for l in "${lists[@]}"; do
	[ -f "$l" ] || { echo "check-skiplists: $l: no such list" >&2; exit 2; }
done

status=0
fail() {
	echo "check-skiplists: $*"
	status=1
}

# entries LIST: "<lineno> <package> <test> <reason...>" per entry, the package without the module prefix.
entries() {
	local n=0 line entry reason pkg test scope extra
	while IFS= read -r line || [ -n "$line" ]; do
		n=$((n + 1))
		case "$line" in "" | "#"*) continue ;; esac
		entry="${line%%[[:space:]]#*}"
		reason="${line#"$entry"}"
		reason="${reason#*#}"
		read -r pkg test scope extra <<<"$entry" || true
		if [ -z "${pkg:-}" ] || [ -z "${test:-}" ] || [ -n "${extra:-}" ] || [ -z "${reason// /}" ] ||
			{ [ -n "${scope:-}" ] && ! [[ "$scope" =~ ^row=[a-z0-9][a-z0-9.-]*$ ]]; }; then
			echo "$n - - malformed: $line"
			continue
		fi
		pkg="${pkg#"$module"/}"
		echo "$n $pkg $test $reason"
	done <"$1"
}

for l in "${lists[@]}"; do
	declare -A seen=()
	while read -r n pkg test reason; do
		if [ "$pkg" = - ]; then
			fail "$l:$n: malformed entry: want \"<package> <test> [row=ROW] # <reason>\", got: ${reason#malformed: }"
			continue
		fi
		top="${test%%/*}"
		if ! [[ "$top" =~ ^Test[A-Za-z0-9_]*$ ]]; then
			fail "$l:$n: $pkg $test: not a test name"
			continue
		fi
		if [ -n "${seen["$pkg $test"]:-}" ]; then
			fail "$l:$n: $pkg $test is listed twice (first at line ${seen["$pkg $test"]})"
		fi
		seen["$pkg $test"]=$n
		if [ ! -d "$pkg" ]; then
			fail "$l:$n: $pkg: no such package directory"
			continue
		fi
		shopt -s nullglob
		files=("$pkg"/*_test.go)
		shopt -u nullglob
		if [ "${#files[@]}" -eq 0 ] || ! grep -q -- "^func $top(" "${files[@]}"; then
			fail "$l:$n: $pkg $test: no func $top( in $pkg/*_test.go"
		fi
	done < <(entries "$l")
	unset seen
done

# The skips nobody listed yet: the tests that skip, or may skip, for want of root (tools/rootskips reads the syntax
# tree), in the two unprivileged builds the CI steps run. A "test" candidate (its own statements skip for a process
# that is not root, directly or through a helper) becomes a skip result in a go test -json stream and goes through
# scripts/skipgate.sh with the step's list, so the rule that allows a skip is that script's, the one the step itself
# applies; a "sub" candidate (the skip is somewhere the tool cannot name: a subtest's closure, a branch, a loop, or
# under a condition that also holds another term) needs an entry for its test or one of its subtests. A skip that is no needs-root skip is cleared in the test file by a
# `// rootskips:ignore <reason>` comment on its line or the line before; nothing here lists a test on its own.
rootskips_check() { # LABEL LIST TOOLFLAGS...
	local label=$1 list=$2 pkg_path dir test kind pos events cand gate_out rc unlisted
	shift 2
	cand=$(mktemp) events=$(mktemp)
	if ! "$tool" "$@" . >"$cand"; then
		fail "$label: tools/rootskips could not read the test files"
		rm -f "$cand" "$events"
		return
	fi
	while IFS=$'\t' read -r dir test kind pos; do
		[ -n "$test" ] || continue
		if [ "$dir" = . ]; then pkg_path=$module; else pkg_path=$module/$dir; fi
		if [ "$kind" = test ]; then
			printf '{"Action":"skip","Package":"%s","Test":"%s"}\n' "$pkg_path" "$test" >>"$events"
		elif ! entries "$list" | awk -v p="$dir" -v t="$test" '$2 == p && ($3 == t || index($3, t "/") == 1) { ok = 1 } END { exit !ok }'; then
			fail "$label: $dir $test ($pos) may skip for want of root (in a branch, a closure or a subtest), and $list names neither it nor one of its subtests"
		fi
	done <"$cand"
	if [ -s "$events" ]; then
		rc=0
		gate_out=$(./scripts/skipgate.sh "$list" "$events" 2>&1) || rc=$?
		if [ "$rc" != 0 ]; then
			unlisted=0
			while read -r _ dir test; do
				unlisted=1
				fail "$label: $dir $test skips for want of root and $list does not allow it (list it with its reason)"
			done < <(grep '^UNLISTED' <<<"$gate_out" || true)
			[ "$unlisted" = 1 ] || fail "$label: scripts/skipgate.sh gave no verdict (exit $rc): $gate_out"
		fi
	fi
	rm -f "$cand" "$events"
}
command -v jq >/dev/null || { echo "check-skiplists: needs jq (scripts/skipgate.sh judges the root-gated tests)" >&2; exit 2; }
tool_dir=$(mktemp -d)
trap 'rm -rf "$tool_dir"' EXIT
tool=$tool_dir/rootskips
if "${GO:-go}" build -o "$tool" ./tools/rootskips; then
	rootskips_check "unit build" test/unit-skips.txt -cgo
	rootskips_check "integration build" test/integration-skips.txt -tags integration
else
	fail "tools/rootskips does not build"
fi

# The tests the workflows run and require. CHECK_WORKFLOWS names another directory (the script's own test).
wfdir="${CHECK_WORKFLOWS:-.github/workflows}"
shopt -s nullglob
wfs=("$wfdir"/*.yml)
shopt -u nullglob
# The repository's own test files (tracked, or new and not ignored), never a nested checkout under .claude/worktrees,
# and only their func lines: the concatenation of every worktree's tests made grep's regex overflow its stack.
tests_tree=$(./scripts/tree-files.sh | while IFS= read -r -d '' test_file; do
	case "$test_file" in
		*_test.go) printf '%s\0' "$test_file" ;;
	esac
done | xargs -0 -r grep -h '^func ' --)
for wf in "${wfs[@]}"; do
	while IFS= read -r pat; do
		IFS='|' read -ra alts <<<"$pat"
		for alt in "${alts[@]}"; do
			grep -Eq -- "^func [A-Za-z0-9_]*(${alt})[A-Za-z0-9_]*\(" <<<"$tests_tree" ||
				fail "$wf: -test.run (or VM_RUN) names $alt, which matches no func in any _test.go file"
		done
	done < <(grep -v '^[[:space:]]*#' "$wf" | grep -oE -- "(-test\.run |VM_RUN=)'[^']*'" | sed -E "s/^(-test\.run |VM_RUN=)'(.*)'\$/\2/")
	while read -r name; do
		[ -n "$name" ] || continue
		grep -q -- "^func ${name}(" <<<"$tests_tree" ||
			fail "$wf: a --- PASS loop requires $name, which is no func in any _test.go file"
	done < <(awk '/^[[:space:]]*#/ { next }
		/for t in / { on = 1 }
		on { line = $0; if (sub(/.*for t in /, "", line) == 0) {} sub(/;[[:space:]]*do.*/, "", line); n = split(line, w, /[[:space:]\\]+/)
			for (i = 1; i <= n; i++) if (w[i] ~ /^Test/) print w[i]
			if ($0 ~ /;[[:space:]]*do/) on = 0 }' "$wf")
done

if [ "$status" = 0 ]; then
	echo "check-skiplists: ${lists[*]} hold"
fi
exit "$status"
