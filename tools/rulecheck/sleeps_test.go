// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"flag"
	"fmt"
	"go/ast"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// updateSleeps rewrites baseline_sleeps.txt from the tree (scripts/regen.sh). It lowers counts, drops files that have
// none left, and moves a count from one file to another; it refuses any rise of the total.
var updateSleeps = flag.Bool("update-sleeps", false, "rewrite baseline_sleeps.txt from the tree's time.Sleep calls in test files; refuses a rise")

// A test that waits for an event with a fixed sleep and then asserts passes on a quiet machine and fails on a
// loaded one (32 failed CI and gate rounds in one week, most of them such waits). The way out is testutil.Eventually
// (a wait that ends the moment the event happens, up to one ceiling) and an injected clock; this ratchet only keeps
// the number of time.Sleep calls in _test.go files from rising while the tests are moved. baseline_sleeps.txt counts
// them per file, exactly: a file that sleeps more, or a new file that sleeps, fails the test; a file that sleeps less
// fails it too until the baseline is lowered (scripts/regen.sh), so a count that fell cannot rise back to where it
// was. A file of the baseline that this tree does not have (the public export leaves private files out) is not
// checked.
//
// A sleep that is the thing under test (a pause that gives a signal time to be delivered, an interval a product
// documents) stays, and is counted like the rest: lowering the count is for the sleeps that wait for an event.

// sleepSites counts the uses of time.Sleep in each test file, the calls and any other reference to the function.
func sleepSites(srcs []testSource) map[string]int {
	out := map[string]int{}
	for _, s := range srcs {
		ast.Inspect(s.File, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Sleep" {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && s.Imports[id.Name] == "time" {
				out[s.Rel]++
			}
			return true
		})
	}
	return out
}

const sleepsBaseline = "baseline_sleeps.txt"

func readSleepsBaseline() (map[string]int, error) {
	f, err := os.Open(sleepsBaseline)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rows := map[string]int{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		row := strings.TrimSpace(sc.Text())
		if row == "" || strings.HasPrefix(row, "#") {
			continue
		}
		fields := strings.Split(row, "\t")
		if len(fields) != 2 {
			return nil, fmt.Errorf("%s: invalid row %q", sleepsBaseline, row)
		}
		n, err := strconv.Atoi(fields[1])
		if err != nil || n < 1 {
			return nil, fmt.Errorf("%s: bad count in %q", sleepsBaseline, row)
		}
		if _, dup := rows[fields[0]]; dup {
			return nil, fmt.Errorf("%s: %s twice", sleepsBaseline, fields[0])
		}
		rows[fields[0]] = n
	}
	return rows, sc.Err()
}

func sum(m map[string]int) (total int) {
	for _, n := range m {
		total += n
	}
	return total
}

func TestTimeSleepInTestsMayOnlyFall(t *testing.T) {
	measured := sleepSites(treeTestSources(t))
	if *updateSleeps {
		old, err := readSleepsBaseline()
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if os.IsNotExist(err) {
			old = nil
		}
		if old != nil && sum(measured) > sum(old) {
			t.Fatalf("the count of time.Sleep in test files would rise from %d to %d: the baseline is a ratchet and is never raised; wait for the event with testutil.Eventually instead", sum(old), sum(measured))
		}
		files := make([]string, 0, len(measured))
		for f := range measured {
			files = append(files, f)
		}
		slices.Sort(files)
		var b strings.Builder
		fmt.Fprintf(&b, "# time.Sleep calls in _test.go files, per file (tools/rulecheck/sleeps_test.go). The total, %d, may only fall.\n", sum(measured))
		b.WriteString("# Rewritten by scripts/regen.sh (go test ./tools/rulecheck -run TestTimeSleepInTestsMayOnlyFall -update-sleeps); it refuses a rise.\n")
		for _, f := range files {
			fmt.Fprintf(&b, "%s\t%d\n", f, measured[f])
		}
		if err := os.WriteFile(sleepsBaseline, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		fmt.Printf("REGEN: time.Sleep in test files: %d (was %d)\n", sum(measured), sum(old))
		return
	}
	base, err := readSleepsBaseline()
	if err != nil {
		t.Fatal(err)
	}
	for file, n := range measured {
		want, ok := base[file]
		switch {
		case !ok:
			t.Errorf("%s has %d time.Sleep call(s) and the baseline has none: wait for the event with testutil.Eventually (or an injected clock), not for a time; if the sleep is the thing under test, move one out of another file first (the total may only fall)", file, n)
		case n > want:
			t.Errorf("%s: %d time.Sleep calls, the baseline allows %d: the count may only fall; wait for the event with testutil.Eventually", file, n, want)
		case n < want:
			t.Errorf("%s: %d time.Sleep calls, the baseline records %d: run scripts/regen.sh to record the lower count (a count that fell must not rise back)", file, n, want)
		}
	}
	for file := range base {
		if _, ok := measured[file]; ok {
			continue
		}
		if _, err := os.Stat("../../" + file); err == nil {
			t.Errorf("%s no longer sleeps: run scripts/regen.sh to drop its row", file)
		}
	}
}
