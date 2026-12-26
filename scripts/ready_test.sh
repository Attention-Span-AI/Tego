#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# ready_test.sh — scripts/ready.sh over a throwaway repository whose checks are stand-ins that only log their own
# call, so nothing here builds or tests Tego:
#   1. the checks the tree-wide rules need run whatever the plan selects (every vet tag set over the whole tree, skip
#      lists, check-fd against the merge base, the tests that read the tree, ./scripts/'s Go tests, precommit_test.sh's
#      hook lists, regen --check, the public build), and the
#      package-scoped ones (unit, tegotesthooks, integration, lint) follow the plan; a full plan runs everything;
#   2. every check runs through HEAVY, in a scratch HOME, the tegotesthooks run with no TEGO_TEST_* variable and the
#      integration run with the real HOME;
#   3. the table lists a failing check as FAIL and the run still ends with the checks after it; the exit status is 1;
#      a missing tool is NOT-RUN and gives 3; the quick checks come first in the table;
#   4. the BPF object check and the public cut tree's tests run only when their files changed (or FULL=1), an entry
#      of changes/ among them; every command of the Makefile's lint target is one of the checks;
#   5. a bad setting is refused with 2, and no plan from tools/affected means the full run.
# Exit: 0 when all hold, 1 otherwise.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
repo="$PWD"
fail=0
bad() { echo "FAIL: $*"; fail=1; }

work="$(mktemp -d "${TMPDIR:-/tmp}/ready-test.XXXXXX")" || exit 1
if [ -n "${READY_TEST_KEEP:-}" ]; then echo "ready_test: keeping $work"; else trap 'rm -rf "$work"' EXIT; fi
fx="$work/fx"
mkdir -p "$fx/scripts" "$fx/bin" "$fx/internal/a" "$fx/internal/b" "$fx/internal/bpf" "$fx/tools/oss" "$fx/docs" "$fx/.githooks"

# stub NAME: a script that logs its call and fails when READY_TEST_FAIL names it.
stub() {
	cat >"$1" <<'EOF'
#!/usr/bin/env bash
printf '%s %s [heavy=%s home=%s cfg=%s tmp=%s]\n' "$(basename "$0")" "$*" "${READY_TEST_HEAVY:-no}" "$HOME" "${TEGO_CONFIG-unset}" "$TMPDIR" >>"$CALLS"
case "$(basename "$0")" in a_test.sh | lint-untagged.sh) echo start >>"$CALLS.lint"; sleep 0.3; echo end >>"$CALLS.lint" ;; esac
case "$(basename "$0") $*" in oss-cut-test.sh* | gated-test.sh*"-tags integration"*) echo start >>"$CALLS.integ"; sleep 0.3; echo end >>"$CALLS.integ" ;; esac
[ "${READY_TEST_FAIL:-}" != "$(basename "$0")" ] || { echo "stub: failing on purpose"; exit 1; }
EOF
	chmod +x "$1"
}
for s in gofmt-clean check-spdx check-skiplists check-exits check-fd check-licenses vet-platforms gated-test lint-untagged regen check-bpf-objects oss-cut-test a_test b_test precommit_test; do
	stub "$fx/scripts/$s.sh"
done
# a_test.sh names golangci-lint, as check-fd_test.sh does, so the self-test runner gives it the lint folder; b_test.sh does not.
printf '# runs golangci-lint\n' >>"$fx/scripts/a_test.sh"
cat >"$fx/scripts/tree-files.sh" <<'EOF'
#!/usr/bin/env bash
printf 'scripts/a_test.sh\0scripts/b_test.sh\0scripts/b.sh\0scripts/precommit_test.sh\0'
EOF
chmod +x "$fx/scripts/tree-files.sh"
cat >"$fx/scripts/check-paths.py" <<'EOF'
import os
open(os.environ["CALLS"], "a").write("check-paths.py [heavy=%s]\n" % os.environ.get("READY_TEST_HEAVY", "no"))
EOF
cat >"$fx/tools/oss/public_build.py" <<'EOF'
import os
open(os.environ["CALLS"], "a").write("public_build.py [heavy=%s]\n" % os.environ.get("READY_TEST_HEAVY", "no"))
EOF
cat >"$fx/tools/oss/test_stub.py" <<'EOF'
import unittest


class T(unittest.TestCase):
    def test_ok(self):
        self.assertTrue(True)
EOF
: >"$fx/tools/oss/cut_test.py"
cat >"$fx/scripts/precommit.sh" <<'EOF'
	pc_add tests hooks "unit tests (-tags tegotesthooks)" step hooks_test ./internal/a/ ./internal/b/
EOF
cp "$repo/scripts/ready.sh" "$repo/scripts/precommit-runner.sh" "$fx/scripts/"
# The Go stand-in: `go run ./tools/affected` prints $PLAN (or fails with READY_TEST_NOPLAN); every other call is logged.
cat >"$fx/bin/go" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
env) case "${2:-}" in CGO_ENABLED) echo 0 ;; *) echo /nonexistent-go-cache ;; esac; exit 0 ;;
run) if [ "${2:-}" = ./tools/affected ]; then [ -z "${READY_TEST_NOPLAN:-}" ] || exit 1; cat "$PLAN"; exit 0; fi ;;
esac
printf 'go %s [heavy=%s home=%s cfg=%s]\n' "$*" "${READY_TEST_HEAVY:-no}" "$HOME" "${TEGO_CONFIG-unset}" >>"$CALLS"
[ "${READY_TEST_FAIL:-}" != "go $*" ] || { echo "stub: failing on purpose"; exit 1; }
EOF
cat >"$fx/bin/wrap" <<'EOF'
#!/usr/bin/env bash
export READY_TEST_HEAVY=1
exec "$@"
EOF
cat >"$fx/bin/golangci-lint" <<'EOF'
#!/usr/bin/env bash
printf 'golangci-lint %s [heavy=%s tmp=%s]\n' "$*" "${READY_TEST_HEAVY:-no}" "$TMPDIR" >>"$CALLS"
echo start >>"$CALLS.lint"
sleep 0.3
echo end >>"$CALLS.lint"
EOF
cat >"$fx/bin/shellcheck" <<'EOF'
#!/usr/bin/env bash
printf 'shellcheck %s [heavy=%s]\n' "$*" "${READY_TEST_HEAVY:-no}" >>"$CALLS"
EOF
chmod +x "$fx/bin/go" "$fx/bin/wrap" "$fx/bin/golangci-lint" "$fx/bin/shellcheck"
printf 'package a\n' >"$fx/internal/a/a.go"
printf 'bin/\n__pycache__/\n' >"$fx/.gitignore"
git -C "$fx" init -q -b main
git -C "$fx" config user.email ready-test@example.invalid
git -C "$fx" config user.name ready-test
git -C "$fx" add -A
git -C "$fx" commit -q -m base
base="$(git -C "$fx" rev-parse HEAD)"
printf 'package a\n\nfunc F() {}\n' >"$fx/internal/a/a.go"
git -C "$fx" commit -q -am change

scoped_plan="$work/scoped.plan"
cat >"$scoped_plan" <<'EOF'
mode scoped
vet - ./internal/a
test - ./internal/a
run - ^(TestX)$ ./internal/b
test tegotesthooks ./internal/a
test integration ./internal/a
lint ./internal/a ./internal/b
EOF
full_plan="$work/full.plan"
printf 'mode full\nreason global input (scripts/: the gate'"'"'s own scripts)\n' >"$full_plan"
docs_plan="$work/docs.plan"
printf 'mode docs\ntest - ./internal/a\n' >"$docs_plan"

# ready NAME PLAN [VAR=VALUE...]: runs the copy of ready.sh in the fixture; its output in $work/NAME.out, status in $rc.
rc=0
runs=0
ready() {
	local name=$1 plan=$2
	shift 2
	runs=$((runs + 1))
	: >"$work/$name.calls"
	: >"$work/$name.calls.lint"
	: >"$work/$name.calls.integ"
	(cd "$fx" && env -i PATH="/usr/bin:/bin" HOME="$HOME" TMPDIR="$work" CALLS="$work/$name.calls" PLAN="$plan" \
		HEAVY="$fx/bin/wrap" GO="$fx/bin/go" GOLANGCI_LINT="$fx/bin/golangci-lint" SHELLCHECK="$fx/bin/shellcheck" \
		BASE="$base" READY_OUT="$work/out-$name-$runs" "$@" ./scripts/ready.sh) >"$work/$name.out" 2>&1
	rc=$?
}
# called NAME PATTERN: the check's log has a line matching PATTERN (a fixed string).
called() { grep -qF -- "$2" "$work/$1.calls" || bad "$1: no call '$2' (calls: $work/$1.calls)"; }
notcalled() { ! grep -qF -- "$2" "$work/$1.calls" || bad "$1: unexpected call '$2'"; }
row() { grep -E "^$2 +$3" "$work/$1.out" >/dev/null || bad "$1: no table row $2 '$3' (output: $work/$1.out)"; }

# 1. a scoped plan: the tree-wide checks always, the package-scoped ones as the plan says.
ready scoped "$scoped_plan"
[ "$rc" = 0 ] || bad "scoped: exit $rc, want 0 (output: $work/scoped.out)"
grep -q 'ready: every check passed' "$work/scoped.out" || bad "scoped: no verdict (output: $work/scoped.out)"
for want in 'gofmt-clean.sh' 'check-spdx.sh' 'check-skiplists.sh' 'check-exits.sh' 'check-licenses.sh' 'vet-platforms.sh' 'check-paths.py' \
	"check-fd.sh --base $base" 'go run ./tools/rulecheck' 'go run ./tools/isocheck' 'go build ./...' 'go vet ./...' \
	'go vet -tags integration ./...' \
	'go vet -tags tegotesthooks ./...' 'go vet -tags chrome ./...' 'regen.sh --check' 'public_build.py' \
	'gated-test.sh test/unit-skips.txt 0 -count=1 -p 2 ./tools/...' \
	'gated-test.sh test/unit-skips.txt 0 -count=1 -p 2 ./scripts/' \
	'gated-test.sh test/unit-skips.txt 0 -count=1 -p 2 ./internal/selfbin/ ./pkg/spec/record/ ./internal/ledger/' \
	'precommit_test.sh'; do
	called scoped "$want"
done
# precommit_test.sh is the one self-test that runs whatever changed (it holds the gate's hook lists to the tree).
notcalled scoped 'a_test.sh'
notcalled scoped 'b_test.sh'
# The package-scoped checks follow the plan.
called scoped 'gated-test.sh test/unit-skips.txt 0 -count=1 -p 2 ./internal/a'
called scoped 'gated-test.sh test/unit-skips.txt 0 -count=1 -p 2 -run ^(TestX)$ ./internal/b'
called scoped 'go test -count=1 -timeout 40m -p 2 -tags tegotesthooks ./internal/a'
called scoped 'gated-test.sh test/integration-skips.txt 0 -count=1 -p 2 -tags integration ./internal/a'
called scoped 'gated-test.sh test/integration-skips.txt 0 -count=1 -p 2 -tags integration ./test/conformance/'
called scoped 'golangci-lint run --config .golangci.yml ./internal/a ./internal/b'
called scoped 'lint-untagged.sh ./internal/a ./internal/b'
# Both lint forms run in a temporary folder of their own (golangci-lint's lock file lives there).
for lint in 'golangci-lint run --config .golangci.yml' 'lint-untagged.sh'; do
	grep -F "$lint" "$work/scoped.calls" | grep -q "tmp=$work/rl\.[A-Za-z0-9]*\]" || bad "scoped: '$lint' did not get a temporary folder of its own"
done
notcalled scoped 'unit-skips.txt 0 -count=1 -p 2 ./...'
notcalled scoped 'oss-cut-test.sh'
notcalled scoped 'shellcheck'
# 2. HEAVY wraps every check; the checks see a scratch HOME; the hooks run has no TEGO_TEST_* variable and the
# integration run has the real HOME.
! grep -v 'heavy=1' "$work/scoped.calls" | grep -q . || bad "scoped: a check ran outside HEAVY: $(grep -v 'heavy=1' "$work/scoped.calls" | head -n 2)"
grep -F 'gated-test.sh test/unit-skips.txt 0 -count=1 -p 2 ./internal/a' "$work/scoped.calls" | grep -q "home=$HOME " &&
	bad "scoped: the unit run saw the real HOME"
grep -F 'gated-test.sh test/unit-skips.txt 0 -count=1 -p 2 ./internal/a' "$work/scoped.calls" | grep -q 'cfg=unset' &&
	bad "scoped: the unit run had no TEGO_CONFIG"
grep -F -- '-tags tegotesthooks ./internal/a' "$work/scoped.calls" | grep -q 'cfg=unset' || bad "scoped: the hooks run had a TEGO_CONFIG"
grep -F 'test/integration-skips.txt' "$work/scoped.calls" | grep -q "home=$HOME " || bad "scoped: the integration run did not get the real HOME"
grep -F 'test/integration-skips.txt' "$work/scoped.calls" | grep -q 'cfg=unset' || bad "scoped: the integration run had a TEGO_CONFIG"
# 3. the table: quick checks first, then the vets, then the tests.
t="$work/scoped.out"
line() { grep -n -E "^(pass|FAIL|skip|NOT-RUN|KILLED) +$1" "$t" | head -n 1 | cut -d: -f1; }
g="$(line gofmt)" v="$(line 'go vet -tags chrome')" u="$(line 'unit tests: ./tools/')" i="$(line 'integration tests')"
{ [ -n "$g" ] && [ -n "$v" ] && [ -n "$u" ] && [ -n "$i" ] && [ "$g" -lt "$v" ] && [ "$v" -lt "$u" ] && [ "$u" -lt "$i" ]; } ||
	bad "scoped: the table is not in order gofmt ($g), vets ($v), tests ($u), integration ($i)"
row scoped pass 'script self-tests \(1\)'
row scoped skip 'public cut tree tests'
grep -q "^pass .*gofmt .* $work/out-scoped-1/" "$t" || bad "scoped: the table names no log path for a check"

# 4. a full plan: every package.
ready full "$full_plan"
[ "$rc" = 0 ] || bad "full: exit $rc, want 0 (output: $work/full.out)"
called full 'gated-test.sh test/unit-skips.txt 0 -count=1 -p 2 ./...'
called full 'gated-test.sh test/integration-skips.txt 0 -count=1 -p 2 -tags integration ./...'
called full 'go test -count=1 -timeout 40m -p 2 -tags tegotesthooks ./internal/a/ ./internal/b/'
called full 'golangci-lint run --config .golangci.yml ./...'
called full 'a_test.sh'
# The self-tests run golangci-lint too: they share the lint step's folder (and its job, so never beside it).
grep -F 'a_test.sh' "$work/full.calls" | grep -q "tmp=$work/rl\.[A-Za-z0-9]*\]" || bad "full: the self-test that runs golangci-lint did not get the lint folder"
called full 'b_test.sh'
grep -F 'b_test.sh' "$work/full.calls" | grep -q "tmp=$work\]" || bad "full: a self-test that does not run golangci-lint lost the caller's temporary folder"
# ... and never run beside a lint step: golangci-lint holds a lock there.
awk '$1 == "start" { d++; if (d > 1) over = 1 } $1 == "end" { d-- } END { exit over }' "$work/full.calls.lint" ||
	bad "full: the script self-tests ran beside a golangci-lint step (their log: $work/full.calls.lint)"
[ "$(grep -c '^start' "$work/full.calls.lint")" -ge 3 ] || bad "full: the lint-like steps did not all run"
called full 'shellcheck -e SC1091'
notcalled full 'oss-cut-test.sh'
# Every command of the Makefile's lint target is a check here: the day `make lint` gains a step, this names it.
lint_recipe="$(sed -n '/^lint:/{n;p;}' "$repo/Makefile")"
lint_cmds=0
while IFS= read -r cmd; do
	# The command as a stand-in logs it: no VAR="..." words before it, go for $(GO), a script by its name alone.
	cmd="$(sed -E -e 's/^[[:space:]]+//' -e 's/^([A-Z_]+="[^"]*" )+//' -e 's/\$\(GO\)/go/g' -e 's#^python3 -I \./scripts/##' \
		-e 's#^\./scripts/##' -e "s/'integration tegobpf'/integration,tegobpf/" -e 's/[[:space:]]+$//' <<<"$cmd")"
	[ -n "$cmd" ] || continue
	lint_cmds=$((lint_cmds + 1))
	grep -qF -- "$cmd" "$work/full.calls" || bad "full: \`make lint\` runs '$cmd' and no check of ready.sh does (calls: $work/full.calls)"
done <<<"${lint_recipe// && /$'\n'}"
[ "$lint_cmds" -ge 10 ] || bad "the Makefile's lint recipe was not read ($lint_cmds commands): the comparison with ready.sh's checks did not happen"
# FULL=1 adds the cut tree's tests, and needs no plan.
ready fullflag "$scoped_plan" FULL=1
[ "$rc" = 0 ] || bad "FULL=1: exit $rc, want 0 (output: $work/fullflag.out)"
called fullflag 'oss-cut-test.sh --discard-tree'
called fullflag 'gated-test.sh test/unit-skips.txt 0 -count=1 -p 2 ./...'
notcalled fullflag 'go run ./tools/affected'
# The cut tree's tests never run beside the integration tests: both are whole test runs, and together a slow package
# of either passes its time limit on a busy machine.
awk '$1 == "start" { d++; if (d > 1) over = 1 } $1 == "end" { d-- } END { exit over }' "$work/fullflag.calls.integ" ||
	bad "FULL=1: the cut tree's tests ran beside the integration tests (their log: $work/fullflag.calls.integ)"
[ "$(grep -c '^start' "$work/fullflag.calls.integ")" -ge 2 ] || bad "FULL=1: the integration tests and the cut tree's tests did not both run"

# 5. no plan from tools/affected is the full run.
ready noplan "$scoped_plan" READY_TEST_NOPLAN=1
[ "$rc" = 0 ] || bad "no plan: exit $rc (output: $work/noplan.out)"
called noplan 'gated-test.sh test/unit-skips.txt 0 -count=1 -p 2 ./...'
grep -q 'tools/affected found no plan' "$work/noplan.out" || bad "no plan: the run did not say why it is full"

# 6. a docs plan has no lint line: lint is skipped, the tree-wide checks run.
ready docs "$docs_plan"
[ "$rc" = 0 ] || bad "docs: exit $rc (output: $work/docs.out)"
row docs skip 'golangci-lint'
called docs 'check-skiplists.sh'
called docs 'precommit_test.sh'
called docs 'gated-test.sh test/unit-skips.txt 0 -count=1 -p 2 ./scripts/'
notcalled docs 'golangci-lint run'

# 7. a failing check is a FAIL row, the checks after it still run, and the status is 1; in a later phase too.
for victim in check-exits.sh 'go vet -tags integration ./...' 'regen.sh'; do
	ready failing "$scoped_plan" READY_TEST_FAIL="$victim"
	[ "$rc" = 1 ] || bad "failing $victim: exit $rc, want 1"
	grep -qE '^FAIL ' "$work/failing.out" || bad "failing $victim: no FAIL row (output: $work/failing.out)"
	grep -q 'ready: failed:' "$work/failing.out" || bad "failing $victim: no verdict naming the failure"
	grep -q 'every check passed' "$work/failing.out" && bad "failing $victim: said every check passed"
	called failing 'check-licenses.sh'
	called failing 'public_build.py'
	called failing 'test/integration-skips.txt'
done
ready failing "$scoped_plan" READY_TEST_FAIL=gated-test.sh
[ "$rc" = 1 ] || bad "failing gated-test.sh: exit $rc, want 1"
grep -E '^FAIL +(unit|integration) tests' "$work/failing.out" >/dev/null || bad "failing gated-test.sh: the unit and integration rows are not FAIL"

# 8. a missing tool is NOT-RUN, never a pass.
ready missing "$scoped_plan" GOLANGCI_LINT="$work/no-such-linter"
[ "$rc" = 3 ] || bad "missing linter: exit $rc, want 3 (output: $work/missing.out)"
row missing NOT-RUN 'golangci-lint'
grep -q 'every check passed' "$work/missing.out" && bad "missing linter: said every check passed"

# 9. the cut tree's tests run when their files changed.
# An entry of changes/ alone: the public CHANGELOG the cut tree's tests read is made from the entries.
mkdir -p "$fx/changes"
printf 'class: open\n' >"$fx/changes/20260101-0000-x-01.frag"
ready entry "$scoped_plan"
[ "$rc" = 0 ] || bad "entry: exit $rc (output: $work/entry.out)"
called entry 'oss-cut-test.sh --discard-tree'
mkdir -p "$fx/internal/bpf" "$fx/docs"
printf 'x\n' >"$fx/internal/bpf/obj.o"
printf 'page\n' >"$fx/docs/page.md"
ready touched "$scoped_plan"
[ "$rc" = 0 ] || bad "touched: exit $rc (output: $work/touched.out)"
called touched 'oss-cut-test.sh --discard-tree'
grep -F 'oss-cut-test.sh' "$work/touched.calls" | grep -q "home=$HOME " || bad "touched: the cut tree's tests did not get the real HOME"

# 10. settings.
# A log folder that holds an earlier run is refused: the runner reads its result files as this run's.
ready reuse "$scoped_plan" "READY_OUT=$work/out-scoped-1"
[ "$rc" = 2 ] || bad "READY_OUT of an earlier run: exit $rc, want 2"
grep -q 'is not empty' "$work/reuse.out" || bad "READY_OUT of an earlier run: no reason given (output: $work/reuse.out)"
ready badjobs "$scoped_plan" READY_JOBS=0
[ "$rc" = 2 ] || bad "READY_JOBS=0: exit $rc, want 2"
ready badphase "$scoped_plan" READY_PHASES=static,tests
[ "$rc" = 2 ] || bad "READY_PHASES=static,tests: exit $rc, want 2"
# The base: BASE, else git config ready.base, else the local default branch.
git -C "$fx" config ready.base "$base"
ready cfgbase "$scoped_plan" BASE=
grep -q "mode scoped since $base " "$work/cfgbase.out" || bad "ready.base: the run did not count the change from the configured base (output: $work/cfgbase.out)"
git -C "$fx" config --unset ready.base
ready defbase "$scoped_plan" BASE=
grep -q 'mode scoped since main ' "$work/defbase.out" || bad "no BASE: the run did not fall back to the local main branch (output: $work/defbase.out)"
ready nobase "$scoped_plan" BASE=no-such-revision
[ "$rc" = 2 ] || bad "BASE=no-such-revision: exit $rc, want 2"
ready phases "$scoped_plan" READY_PHASES=static READY_JOBS=1
[ "$rc" = 0 ] || bad "READY_PHASES=static: exit $rc (output: $work/phases.out)"
notcalled phases 'gated-test.sh'
called phases 'check-exits.sh'

[ "$fail" = 0 ] && echo "ready_test: ok"
exit "$fail"
