#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Tests scripts/regen.sh in a small tree of its own: a golden a test rewrites with -update, a step of its own
# flag, a pinned golden it must leave, skip-list entries for a test that is gone and one listed twice, a tree with
# uncommitted changes, --check, --only/--skip/--list, the exit status a person-needed step gives, idempotence, and
# the private layer's steps. The real tree's steps are the guarding tests' own update flags; this holds the script.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/tego-regen-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
GO=${GO:-go}
export GO
fail=0

ok() { echo "ok   $1"; }
# is_eq WANT GOT NAME: ok or bad
is_eq() { if [ "$1" = "$2" ]; then ok "$3"; else bad "$3: got '$2', want '$1'"; fi; }
bad() { echo "FAIL $1" >&2; fail=1; }

# fixture DIR: a one-commit repository with the script and a tree the steps can act on.
fixture() {
	local d=$1
	mkdir -p "$d/scripts" "$d/p/testdata" "$d/q" "$d/r" "$d/test"
	cp "$here/regen.sh" "$here/regen-goldens.py" "$here/regen-skiplists.py" "$d/scripts/"
	printf 'module example.test/rg\n\ngo 1.21\n' >"$d/go.mod"
	# p: an ordinary golden, rewritten by -update
	cat >"$d/p/golden_test.go" <<'EOF'
package p

import (
	"flag"
	"os"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/p.golden")

func TestGolden(t *testing.T) {
	got := "new\n"
	if *update {
		if err := os.WriteFile("testdata/p.golden", []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile("testdata/p.golden")
	if err != nil || string(want) != got {
		t.Fatalf("golden is %q, want %q", want, got)
	}
}
EOF
	printf 'old\n' >"$d/p/testdata/p.golden"
	# q: a step of its own (the flag regen.sh runs as "sites"), with a line only a person can settle when q/needs exists
	cat >"$d/q/q_test.go" <<'EOF'
package q

import (
	"flag"
	"os"
	"testing"
)

var updateSites = flag.Bool("update-sites", false, "rewrite derived.txt")

func TestDerived(t *testing.T) {
	if *updateSites {
		if err := os.WriteFile("derived.txt", []byte("count 2\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat("needs"); err == nil {
			t.Logf("REGEN: NEEDS A PERSON: a start has no sentence yet")
		}
		return
	}
	if b, err := os.ReadFile("derived.txt"); err != nil || string(b) != "count 2\n" {
		t.Fatalf("derived.txt is %q", b)
	}
}
EOF
	printf 'count 1\n' >"$d/q/derived.txt"
	# r: a pinned golden, which regen must never write
	cat >"$d/r/pin_test.go" <<'EOF'
package r

import (
	"flag"
	"os"
	"testing"
)

var updatePin = flag.Bool("update-pin", false, "pinned: rewrite testdata-pin")

func TestPin(t *testing.T) {
	if *updatePin {
		if err := os.WriteFile("pinned.txt", []byte("moved\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
EOF
	printf 'held\n' >"$d/r/pinned.txt"
	printf 'p TestGolden # a person wrote this reason\np TestGone # the test is gone\np TestGolden # the same test twice\nnopkg TestX # no such package\n' >"$d/test/unit-skips.txt"
	git -C "$d" init -q
	git -C "$d" add -A
	git -C "$d" -c user.name=t -c user.email=t@localhost commit -q -m fixture
}

# run NAME WANT_EXIT ARGS...: regen.sh in $fx, output in $tmp/out
run() {
	local name=$1 want=$2 got
	shift 2
	set +e
	(cd "$fx" && ./scripts/regen.sh "$@") >"$tmp/out" 2>&1
	got=$?
	set -e
	if [ "$got" = "$want" ]; then ok "$name"; else
		bad "$name: exit $got, want $want"
		sed 's/^/     /' "$tmp/out" >&2
	fi
}
has() { grep -q -- "$1" "$tmp/out" || { bad "$2: output lacks: $1"; sed 's/^/     /' "$tmp/out" >&2; }; }
lacks() { ! grep -q -- "$1" "$tmp/out" || bad "$2: output has: $1"; }

fx=$tmp/fx
fixture "$fx"

run "the steps are listed" 0 --list
has '^sites ' "list"
has '^goldens ' "list"
has '^skiplists ' "list"

# --check writes nothing and says what is behind
run "--check fails on a tree behind its code" 1 --check
has 'goldens: updated' "check"
has 'sites: updated' "check"
is_eq old "$(cat "$fx/p/testdata/p.golden")" "--check left the golden alone"
is_eq "" "$(git -C "$fx" status --porcelain)" "--check left the tree clean"

# a dirty tree is refused unless told
printf 'x\n' >>"$fx/test/unit-skips.txt"
run "a tree with uncommitted changes is refused" 2
has 'uncommitted changes' "dirty"
git -C "$fx" checkout -q test/unit-skips.txt

# the real run
run "a run rewrites what follows from the code" 0
has 'goldens: updated' "run"
has 'sites: updated' "run"
has 'skiplists: updated' "run"
has 'not done by this script' "run"
is_eq new "$(cat "$fx/p/testdata/p.golden")" "the golden is rewritten"
is_eq "count 2" "$(cat "$fx/q/derived.txt")" "the step's own file is rewritten"
is_eq held "$(cat "$fx/r/pinned.txt")" "a pinned golden is left alone"
has 'pinned, left to a person' "run"
if [ "$(cat "$fx/test/unit-skips.txt")" = 'p TestGolden # a person wrote this reason' ]; then ok "stale skip entries go and the kept reason is untouched"; else
	bad "skip list is: $(cat "$fx/test/unit-skips.txt")"
fi

# idempotent: a second run changes nothing, and --check agrees
git -C "$fx" add -A && git -C "$fx" -c user.name=t -c user.email=t@localhost commit -q -m regenerated
run "a second run is clean" 0
has 'goldens: unchanged' "second"
has 'sites: unchanged' "second"
has 'skiplists: unchanged' "second"
lacks 'updated' "second"
is_eq "" "$(git -C "$fx" status --porcelain)" "the second run changed nothing"
run "--check passes on a current tree" 0 --check
has 'every derived file is current' "check"

# a step that leaves something for a person ends with exit 3, after writing what it can
touch "$fx/q/needs"
git -C "$fx" add -A && git -C "$fx" -c user.name=t -c user.email=t@localhost commit -q -m needs
run "a step with something for a person exits 3" 3
has 'NEEDS A PERSON' "needs"
has 'a start has no sentence yet' "needs"

# --only, --skip and --allow-dirty
printf 'old\n' >"$fx/p/testdata/p.golden"
run "--only runs the named step alone" 0 --allow-dirty --only goldens
has 'goldens: updated' "only"
lacks 'sites:' "only"
printf 'old\n' >"$fx/p/testdata/p.golden"
run "--skip leaves a step out" 3 --allow-dirty --skip goldens
lacks 'goldens:' "skip"
is_eq old "$(cat "$fx/p/testdata/p.golden")" "the skipped step wrote nothing"
run "an unknown argument is a usage error" 2 --nonsense

# the private layer adds steps
printf 'flag_step extra update-sites "an extra step"\nNOT_DONE+=("a private note")\n' >"$fx/scripts/regen-private.sh"
run "the private layer's steps are listed" 0 --list
has '^extra ' "private"
run "the private layer's notes are printed" 3 --allow-dirty --only extra
has 'a private note' "private"

# the flake's vendorHash guard: no flake, no step; a go.sum other than the one nix/go.sum.sha256 names is something for a person,
# with the commands to recompute the hash, in a run and in --check; the recorded sum put right, it passes
run "no flake: the vendorHash step has nothing to check" 0 --allow-dirty --only nixhash
has 'nixhash: unchanged' "nixhash"
printf 'github.com/x/y v1.0.0 h1:aaa=\n' >"$fx/go.sum"
printf '{}\n' >"$fx/flake.nix"
(cd "$fx" && sha256sum go.sum >nix_go.sum.sha256 && mkdir -p nix && mv nix_go.sum.sha256 nix/go.sum.sha256)
git -C "$fx" add -A && git -C "$fx" -c user.name=t -c user.email=t@localhost commit -q -m flake
run "a go.sum the recorded sum names passes" 0 --allow-dirty --only nixhash
has 'nixhash: unchanged' "nixhash"
printf 'github.com/x/y v1.0.1 h1:bbb=\n' >"$fx/go.sum"
git -C "$fx" add -A && git -C "$fx" -c user.name=t -c user.email=t@localhost commit -q -m "go.sum moves"
run "a go.sum that changed since the hash was computed is for a person" 3 --allow-dirty --only nixhash
has 'NEEDS A PERSON' "nixhash stale"
has 'lib.fakeHash' "nixhash stale"
has 'sha256sum go.sum > nix/go.sum.sha256' "nixhash stale"
run "--check fails on a stale vendorHash too" 3 --check --only nixhash
has 'sha256sum go.sum > nix/go.sum.sha256' "nixhash check"
(cd "$fx" && sha256sum go.sum >nix/go.sum.sha256)
git -C "$fx" add -A && git -C "$fx" -c user.name=t -c user.email=t@localhost commit -q -m "hash recomputed"
run "the recorded sum put right passes" 0 --check --only nixhash

[ "$fail" = 0 ] || exit 1
echo "regen_test.sh: all passed"
