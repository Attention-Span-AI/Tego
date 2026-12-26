#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# coverage.sh — statement coverage of the whole module, merged across the suites that exercise it:
#
#   unit         go test ./...
#   integration  go test -tags integration ./... (the unprivileged half: root tests skip here)
#
# Every suite writes binary coverage data
# (GOCOVERDIR, Go 1.20+) for every package of the module (-coverpkg), in atomic mode so the sets merge;
# `go tool covdata` merges them.
#
# A test binary built with -cover that re-executes itself (launch's child stage, the ledger's crash helper,
# the supervisor's target) prints "warning: GOCOVERDIR not set" as that child exits unless GOCOVERDIR is in
# its environment, and a test that reads the child's stderr then fails. So every suite runs with GOCOVERDIR
# set as well as -test.gocoverdir, which is also how those children's own lines get counted. A test that
# still fails under instrumentation is reported and does not stop the collection: this measures coverage,
# and the suites' verdicts come from the jobs that run them uninstrumented.
#
#
# Output in DIR (default bin/coverage): percent.txt, one line per package with its coverage from the unit
# and integration suites;
# coverage.out, the merged profile in the text format `go tool cover -html` reads; and the raw data
# directories.
#
# DIR is emptied first, so it is named by a flag, never by position: a bare word is refused.
# An existing DIR is
# removed only when it holds the marker file this script writes into every DIR it makes; any other
# non-empty path is refused.
#
# Usage: scripts/coverage.sh [--skip-twins] [-o DIR]
#   --skip-twins         the integration run leaves out the packages scripts/tag-twins.py names twins (the tag changes
#                        nothing in them or what they link: the unit run already ran their test binaries, so a second
#                        run adds the same statements to the merged profile); the run is shorter by their time
#   -o DIR               where the output goes (default bin/coverage in the repository)
# Environment: GO (go).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"
GO="${GO:-go}"
usage() {
	sed -n '/^# Usage:/,/^# Environment:/p' "${BASH_SOURCE[0]}" | sed '$d; s/^# \{0,1\}//' >&2
	exit 2
}
skip_twins=0
out="$repo/bin/coverage"
while [ $# -gt 0 ]; do
	case "$1" in
	--skip-twins) skip_twins=1; shift ;;
	-o) [ $# -ge 2 ] || usage; out="$2"; shift 2 ;;
	-o*) out="${1#-o}"; shift ;;
	-h | --help) usage ;;
	-*) echo "coverage: unknown option $1" >&2; usage ;;
	*) echo "coverage: $1: the output directory is -o DIR" >&2; usage ;;
	esac
done
[ -n "$out" ] || usage
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
cd "$repo"
module="$("$GO" list -m)"

marker=.tego-coverage
# shellcheck source=scripts/safe-output-dir.sh
. "$here/safe-output-dir.sh"
out=$(safe_output_dir "$out" "$marker" "$repo") || exit 2
rm -rf -- "$out"
mkdir -p "$out/unit" "$out/integration"
echo "made by scripts/coverage.sh, which empties this directory on its next run" >"$out/$marker"

# Every package of the module is instrumented in every suite, so a line one package's tests reach in
# another package counts, as it does for the privileged suites, whose tests drive launch, the supervisor
# and the BPF loader through each other.
cover=(-cover -covermode=atomic "-coverpkg=$module/...")
# go test's alarm is one clock for a package's whole test binary: ten minutes unless told otherwise, which the longest
# ones need on a hosted runner with two processors. The value and its reason are gated-test.sh's.
alarm=(-timeout "${TEGO_TEST_TIMEOUT:-30m}")

failed=0
echo "== unit"
GOCOVERDIR="$out/unit" "$GO" test -p 4 "${alarm[@]}" "${cover[@]}" ./... -args -test.gocoverdir="$out/unit" ||
	{ echo "coverage: a unit test failed under instrumentation (above); collection goes on" >&2; failed=1; }
echo "== integration (unprivileged)"
itargets=(./...)
if [ "$skip_twins" = 1 ]; then
	# The packages the tag changes something in, from the same listing CI's raced job uses. A listing that fails keeps
	# every package: this run is report-only, and a longer run is the safe answer.
	if plan=$(GO="$GO" "${TEGO_TAG_TWINS:-$here/tag-twins.py}" integration ./... 2>/dev/null) && [ -n "$plan" ]; then
		mapfile -t itargets < <(sed -n 's/^run //p' <<<"$plan")
		echo "coverage: --skip-twins: $(grep -c '^twin ' <<<"$plan" || true) packages are twins and are left out; ${#itargets[@]} stay"
		[ "${#itargets[@]}" -gt 0 ] || itargets=(./...)
	else
		echo "coverage: --skip-twins: the listing failed; every package stays" >&2
	fi
fi
GOCOVERDIR="$out/integration" "$GO" test -p 4 "${alarm[@]}" -tags integration "${cover[@]}" "${itargets[@]}" -args -test.gocoverdir="$out/integration" ||
	{ echo "coverage: an integration test failed under instrumentation (above); collection goes on" >&2; failed=1; }

# percent_of DIRS: "package percent" per line, from `go tool covdata percent`. The package is the word
# before "coverage:", not the line's first: covdata prints "\t<package>\t\t" for every package and then the
# figure with its newline only for one that has statements, so a package with none (bpf, a generated
# bindings-only package) is left at the start of the next package's line. Reading $1 dropped
# internal/bpf, whose 69.7% sat behind such a name, from percent.txt.
percent_of() {
	"$GO" tool covdata percent -i="$1" |
		awk '{ for (i = 2; i < NF; i++) if ($i == "coverage:") { p = $(i + 1); sub(/%$/, "", p); print $(i - 1), p } }' | sort
}
mkdir -p "$out/merged"
"$GO" tool covdata merge -i="$out/unit,$out/integration" -o="$out/merged"
"$GO" tool covdata textfmt -i="$out/merged" -o="$out/coverage.out"
percent_of "$out/unit,$out/integration" >"$out/packages.txt"
{
	printf '%-60s %10s\n' package unit+int
	awk '{ printf "%-60s %9s%%\n", $1, $2 }' "$out/packages.txt"
} >"$out/percent.txt"
echo "== coverage by package ($out/percent.txt)"
cat "$out/percent.txt"
if [ "$failed" = 1 ]; then
	echo "coverage: some tests failed under instrumentation; the figures above omit what they did not reach" >&2
fi
