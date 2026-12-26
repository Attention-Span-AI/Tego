// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"bytes"
	"context"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record/chaincheck"
)

// The property of segments: a run's record cut into segment files at line boundaries is read exactly as the one file
// is, by every reader, whatever the cuts; and cut inside a line it is the documented finding (CHAIN.md §1a), unless
// the one file already failed on an earlier line.

// randomCuts picks the cut offsets of a record: between 0 and 7 of them, each a line start (or 0, or the end), in
// ascending order, repeats allowed: segments of 1 to 8, empty ones among them, trailing ones included.
func randomCuts(rng *rand.Rand, record []byte) []int {
	starts := append([]int{0, len(record)}, lineCuts(record)...)
	cuts := make([]int, rng.IntN(8))
	for i := range cuts {
		cuts[i] = starts[rng.IntN(len(starts))]
	}
	slices.Sort(cuts)
	return cuts
}

// insideCut is an offset strictly inside a line of record, or -1 when there is none.
func insideCut(rng *rand.Rand, record []byte) int {
	var in []int
	for p := 1; p < len(record); p++ {
		if record[p-1] != '\n' {
			in = append(in, p)
		}
	}
	if len(in) == 0 {
		return -1
	}
	return in[rng.IntN(len(in))]
}

// assertSameWhenCutAtLines holds the readers' answers over the cut record to the one file's.
func assertSameWhenCutAtLines(t *testing.T, c oneFileCase, cuts []int) {
	t.Helper()
	want := renderReports(t, c, nil)
	if got := renderReports(t, c, cuts); !slices.Equal(got, want) {
		t.Fatalf("%s cut at %v: the readers' answers differ from the one file's\n got:\n%s\nwant:\n%s", c.key, cuts,
			strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// assertInsideCut holds Verify of a record cut at the offset cut, which is inside a line, to the finding: the line
// the cut falls in is line-malformed, unless the one file failed on an earlier line, whose answer then stands.
func assertInsideCut(t testing.TB, c oneFileCase, cut int, others []int) {
	t.Helper()
	cuts := append(append([]int{}, others...), cut)
	slices.Sort(cuts)
	line := uint64(bytes.Count(c.events[:cut], []byte{'\n'}))
	root := t.TempDir()
	dir := filepath.Join(root, "runs", c.dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var anchor ChainAnchor
	if c.given {
		path := filepath.Join(root, "chain.log")
		if !c.absent {
			if err := os.WriteFile(path, c.anchor, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		anchor = NewFileChainAnchor(path)
	}
	if err := os.WriteFile(filepath.Join(dir, EventsFile), c.events, 0o600); err != nil {
		t.Fatal(err)
	}
	oneRep, oneErr := VerifyRunDirChain(context.Background(), dir, anchor)
	writeSegmented(t, dir, c.events, cuts)
	rep, err := VerifyRunDirChain(context.Background(), dir, anchor)
	verdict, reason := chaincheck.Reason(rep, err, nil)
	oneVerdict, oneReason := chaincheck.Reason(oneRep, oneErr, nil)
	// A line past the bound is found when it is framed, before any rule about the segment it runs through: line-too-long
	// stands at its own line as it does earlier ones.
	if oneRep.AtLine && (oneRep.BrokenLine < line || oneRep.BrokenLine == line && oneReason == "line-too-long") {
		if verdict != oneVerdict || reason != oneReason || rep.BrokenLine != oneRep.BrokenLine || rep.Lines != oneRep.Lines ||
			rep.Head != oneRep.Head {
			t.Fatalf("%s cut inside line %d (offset %d, cuts %v): the one file fails at line %d: %s %s lines %d; "+
				"the segments say %s %s at line %d, %d lines (%v)", c.key, line, cut, cuts, oneRep.BrokenLine, oneVerdict, oneReason,
				oneRep.Lines, verdict, reason, rep.BrokenLine, rep.Lines, err)
		}
		return
	}
	if verdict != "mismatch" || reason != "line-malformed" || !rep.AtLine || rep.BrokenLine != line || rep.Lines != line {
		t.Fatalf("%s cut inside line %d (offset %d, cuts %v): %s %s, at line %v %d, %d lines (%v); want mismatch "+
			"line-malformed at line %d", c.key, line, cut, cuts, verdict, reason, rep.AtLine, rep.BrokenLine, rep.Lines, err, line)
	}
	// The same finding from the pure check over the same bytes, and the segment named.
	if !strings.Contains(err.Error(), "does not end in a newline") {
		t.Fatalf("%s: the finding does not say why: %v", c.key, err)
	}
}

// TestSegmentedEqualsOneFile cuts every chain vector and every ledger fixture in the tree at random line boundaries
// into 1 to 8 segments and holds every reader's answer to the one file's; and cut inside a line, to the finding. The
// seeds are fixed, so a failure names the cuts that make it.
func TestSegmentedEqualsOneFile(t *testing.T) {
	cases := oneFileCases(t)
	runs, inside := 0, 0
	for _, c := range cases {
		if !c.hasEv || len(c.events) == 0 {
			continue
		}
		seeds := uint64(6)
		if len(c.events) > 256<<10 {
			seeds = 1 // the few over-the-bound lines are megabytes: one cut of each kind is the property
		}
		for seed := uint64(1); seed <= seeds; seed++ {
			rng := rand.New(rand.NewPCG(seed, 0x5eed))
			assertSameWhenCutAtLines(t, c, randomCuts(rng, c.events))
			runs++
		}
		for seed := uint64(1); seed <= min(seeds, 3); seed++ {
			rng := rand.New(rand.NewPCG(seed, 0xc0ffee))
			cut := insideCut(rng, c.events)
			if cut < 0 {
				continue
			}
			assertInsideCut(t, c, cut, randomCuts(rng, c.events[:cut]))
			inside++
		}
	}
	if runs < 600 || inside < 300 {
		t.Fatalf("only %d line-boundary runs and %d inside-a-line runs: the tree's cases did not load", runs, inside)
	}
	t.Logf("%d cases, %d runs cut at line boundaries and %d cut inside a line: all as the one file", len(cases), runs, inside)
}

// fuzzMaxEvents bounds the record the fuzz function cuts.
const fuzzMaxEvents = 1 << 16

// FuzzSegmentedEqualsOneFile is the same property over bytes a fuzzer makes: any record, any anchor, any cuts.
func FuzzSegmentedEqualsOneFile(f *testing.F) {
	for _, c := range oneFileCases(f) {
		// A record over the bound below can never be run by the fuzz function (it returns at once): not a seed.
		if c.hasEv && len(c.events) > 0 && len(c.events) <= fuzzMaxEvents && c.dir == stubRun {
			f.Add(c.events, c.anchor, uint64(len(c.events)), uint8(c.key[0]&1))
		}
	}
	f.Fuzz(func(t *testing.T, events, anchor []byte, seed uint64, mode uint8) {
		if len(events) == 0 || len(events) > fuzzMaxEvents {
			return // not a record this property is about; a return, not a skip, so no seed is ever counted as skipped
		}
		c := oneFileCase{key: "fuzz", dir: stubRun, events: events, hasEv: true, anchor: anchor, given: len(anchor) > 0}
		rng := rand.New(rand.NewPCG(seed, uint64(mode)))
		if mode&1 == 0 {
			assertSameWhenCutAtLines(t, c, randomCuts(rng, events))
			return
		}
		if cut := insideCut(rng, events); cut >= 0 {
			assertInsideCut(t, c, cut, randomCuts(rng, events[:cut]))
		}
	})
}
