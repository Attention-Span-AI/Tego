// SPDX-License-Identifier: AGPL-3.0-only

package chaincheck_test

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record/chaincheck"
	chainvectors "github.com/attention-span-ai/tego/spec/record/v1/vectors/chain"
)

// segmentsOf cuts events at the offsets cuts into segment files.
func segmentsOf(events []byte, cuts []int) []chaincheck.File {
	var files []chaincheck.File
	prev := 0
	for i, cut := range append(slices.Clone(cuts), len(events)) {
		files = append(files, chaincheck.File{Name: chaincheck.SegmentName(i), Data: events[prev:cut]})
		prev = cut
	}
	return files
}

// TestCheckSegmentedEqualsOneFile: every one-file shared vector, cut at random line boundaries into 1 to 8 segments
// (empty ones among them), checks to exactly what the one file checks to, in both scopes; cut inside a line it is
// line-malformed at that line unless the one file failed earlier or on that line's length. The pure check's half of
// internal/ledger's TestSegmentedEqualsOneFile.
func TestCheckSegmentedEqualsOneFile(t *testing.T) {
	vs, err := chainvectors.Load()
	if err != nil {
		t.Fatal(err)
	}
	runs := 0
	for _, v := range vs {
		events, has, err := v.Events()
		if err != nil || !has || len(events) == 0 {
			continue
		}
		anchor, given, absent, err := v.Anchor()
		if err != nil {
			t.Fatal(err)
		}
		base := chaincheck.Input{Dir: v.Dir, AnchorGiven: given, Anchor: anchor, NoAnchorFile: absent}
		for _, validate := range []bool{false, true} {
			one := base
			one.Events, one.Validate = events, validate
			wantRep, wantErr := chaincheck.Check(one)
			for seed := uint64(1); seed <= 4; seed++ {
				rng := rand.New(rand.NewPCG(seed, 0xfeed))
				starts := []int{0, len(events)}
				for i, b := range events {
					if b == '\n' {
						starts = append(starts, i+1)
					}
				}
				cuts := make([]int, rng.IntN(8))
				for i := range cuts {
					cuts[i] = starts[rng.IntN(len(starts))]
				}
				slices.Sort(cuts)
				split := base
				split.NoEvents, split.Validate, split.Files = true, validate, segmentsOf(events, cuts)
				gotRep, gotErr := chaincheck.Check(split)
				if gotRep != wantRep || fmt.Sprint(gotErr) != fmt.Sprint(wantErr) {
					t.Fatalf("%s cut at %v (validate %v): %+v %v; the one file gives %+v %v", v.File, cuts, validate, gotRep,
						gotErr, wantRep, wantErr)
				}
				runs++
			}
			// A cut inside a line.
			rng := rand.New(rand.NewPCG(7, 0xbeef))
			var in []int
			for p := 1; p < len(events); p++ {
				if events[p-1] != '\n' {
					in = append(in, p)
				}
			}
			if len(in) == 0 {
				continue
			}
			cut := in[rng.IntN(len(in))]
			line := uint64(bytes.Count(events[:cut], []byte{'\n'}))
			split := base
			split.NoEvents, split.Validate, split.Files = true, validate, segmentsOf(events, []int{cut})
			gotRep, gotErr := chaincheck.Check(split)
			verdict, reason := chaincheck.Reason(gotRep, gotErr, nil)
			wv, wr := chaincheck.Reason(wantRep, wantErr, nil)
			earlier := wantRep.AtLine && (wantRep.BrokenLine < line || wantRep.BrokenLine == line && wr == "line-too-long")
			switch {
			case earlier:
				if gotRep != wantRep || verdict != wv || reason != wr {
					t.Fatalf("%s cut inside line %d: %s %s %+v; the one file fails at line %d: %s %s %+v", v.File, line, verdict,
						reason, gotRep, wantRep.BrokenLine, wv, wr, wantRep)
				}
			case verdict != "mismatch" || reason != "line-malformed" || !gotRep.AtLine || gotRep.BrokenLine != line || gotRep.Lines != line:
				t.Fatalf("%s cut inside line %d (offset %d): %s %s %+v (%v); want mismatch line-malformed at line %d", v.File, line, cut,
					verdict, reason, gotRep, gotErr, line)
			}
			runs++
		}
	}
	if runs < 600 {
		t.Fatalf("only %d runs", runs)
	}
}

// TestCheckNamesFindings: the naming rules' findings from sizes and last bytes alone, with no bytes to read.
func TestCheckNamesFindings(t *testing.T) {
	seg := chaincheck.SegmentName
	for _, tc := range []struct {
		name  string
		facts []chaincheck.NameFact
		err   error
	}{
		{"no segment names", []chaincheck.NameFact{{Name: "lock"}, {Name: "events.jsonl", Size: 4}}, nil},
		{"consecutive", []chaincheck.NameFact{{Name: seg(1), Size: 3, EndsInNewline: true}, {Name: seg(0), Size: 2, EndsInNewline: true}}, nil},
		{"mixed", []chaincheck.NameFact{{Name: "events.jsonl", Size: 4}, {Name: seg(0), Size: 4}}, chaincheck.ErrLedgerReplaced},
		{"a link", []chaincheck.NameFact{{Name: seg(0), Size: 4, NotRegular: true}}, chaincheck.ErrNotRegular},
	} {
		if _, err := chaincheck.CheckNames(tc.facts); err != nil && tc.err == nil || tc.err != nil && !errors.Is(err, tc.err) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.err)
		}
	}
	if i, ok := chaincheck.ParseSegmentName(seg(123456)); !ok || i != 123456 {
		t.Errorf("round trip: %d, %v", i, ok)
	}
}

// TestCheckOfLookalikeNamesOnly: a directory whose only files are named like segments but are not is a directory with
// no record, as one with no files is.
func TestCheckOfLookalikeNamesOnly(t *testing.T) {
	rep, err := chaincheck.Check(chaincheck.Input{Dir: "r-3f9c2a1b-0dllq06ts7400-p3fl15", NoEvents: true,
		Files: []chaincheck.File{{Name: "events.1.jsonl", Data: []byte("x\n")}}})
	if v, r := chaincheck.Reason(rep, err, nil); v != "cannot-check" || r != "no-ledger" {
		t.Fatalf("%s %s (%v)", v, r, err)
	}
}
