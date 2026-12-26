// SPDX-License-Identifier: AGPL-3.0-only

package guide_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/agentid"
	"github.com/attention-span-ai/tego/internal/guide"
	"github.com/attention-span-ai/tego/internal/guide/guidetest"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
)

// guideRows is what the guide says of every agent and run, as text, so that two layouts of the same records compare.
func guideRows(t *testing.T, f *guidetest.Fixture) string {
	t.Helper()
	s := guide.Compute(t.Context(), f.Inputs(t))
	var b strings.Builder
	for _, a := range s.Agents {
		fmt.Fprintf(&b, "%+v\n", a)
	}
	return b.String()
}

// TestGuideReadsASplitRecordAsTheOneFile: the guide's discovery (the run's first line and its state), its stamp of the
// record before and after the check, and the check of the record against the chain anchor give the same answer for every
// run whether the record is one file or split into segments. A verified run is verified, and a run whose record was
// changed is as broken.
func TestGuideReadsASplitRecordAsTheOneFile(t *testing.T) {
	for _, name := range []string{guidetest.Finished, guidetest.Tampered} {
		t.Run(name, func(t *testing.T) {
			f := guidetest.Make(t, name)
			one := guideRows(t, f)
			for _, id := range f.Runs {
				ledgertest.SplitRecord(t, filepath.Join(f.Ledger, id), 3)
			}
			if split := guideRows(t, f); split != one {
				t.Fatalf("the guide reads a split record differently:\none file\n%s\nsplit\n%s", one, split)
			}
			want := agentid.Verified
			if name == guidetest.Tampered {
				want = agentid.Broken
			}
			found := false
			for _, a := range guide.Compute(t.Context(), f.Inputs(t)).Agents {
				for _, r := range a.Runs {
					found = found || r.Verification == want
				}
			}
			if !found {
				t.Fatalf("no run of the split records is %v: %s", want, one)
			}
		})
	}
}

// TestGuideDoesNotVerifyASplitRecordWithAMissingSegment: with a segment gone from the middle, the run is not read as the
// first segment alone and not as verified; the guide says that a run record could not be read.
func TestGuideDoesNotVerifyASplitRecordWithAMissingSegment(t *testing.T) {
	f := guidetest.Make(t, guidetest.Finished)
	id := f.Runs[len(f.Runs)-1]
	dir := filepath.Join(f.Ledger, id)
	b, err := os.ReadFile(filepath.Join(dir, ledger.EventsFile))
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(bytes.TrimSuffix(b, []byte("\n")), []byte("\n"))
	if len(lines) < 2 {
		t.Fatalf("the fixture run has %d lines", len(lines))
	}
	// run_start in segment 0, the rest in segment 2; segment 1 is the one that is gone.
	rest := append(bytes.Join(lines[1:], nil), '\n')
	if err := os.WriteFile(filepath.Join(dir, ledger.SegmentName(0)), lines[0], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ledger.SegmentName(2)), rest, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, ledger.EventsFile)); err != nil {
		t.Fatal(err)
	}
	s := guide.Compute(t.Context(), f.Inputs(t))
	// The record is not whole, so the run is not read: it is not listed as an agent's run, never verified, and the guide
	// says that a run record could not be read.
	for _, a := range s.Agents {
		for _, r := range a.Runs {
			if r.ID == id {
				t.Fatalf("a record with a missing segment was listed as a run: %+v", r)
			}
		}
	}
	said := false
	for _, n := range s.NotKnown {
		said = said || strings.Contains(n, "could not be read")
	}
	if !said {
		t.Fatalf("the guide does not say a run record could not be read: %v", s.NotKnown)
	}
}
