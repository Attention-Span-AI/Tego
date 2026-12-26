// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/internal/ledger"
)

// demoOutcome is what the demonstration run's own record says it did: the figures the guide's closing sentence is
// built from, so the sentence and the run's "refused N" can never disagree.
type demoOutcome struct {
	// refused is the receipt's count of refused actions (receipt.Refusals.Total), the number the run's closing line shows.
	refused int
	// wrote is how many files the run wrote; wroteKnown is false when its record does not list files.
	wrote      int
	wroteKnown bool
}

// guideDemoOutcome reads the record of the demonstration run that has just ended: the newest run under the ledger
// root, taken only when it is the named agent's and was started after since (so an older run is never reported as this
// one). The second result is false when no such record can be read; the sentence then states no number. A variable so
// a test says what the run did without a ledger.
var guideDemoOutcome = func(ctx context.Context, agentName string, since time.Time) (demoOutcome, bool) {
	mc := &machineOnce{stderr: io.Discard}
	dir, err := newestRunDir(mc)
	if err != nil {
		return demoOutcome{}, false
	}
	if minted := runMinted(filepath.Base(dir)); minted.IsZero() || minted.Before(since.Add(-time.Minute)) {
		return demoOutcome{}, false
	}
	r, err := ledger.OpenReader(dir)
	if err != nil {
		return demoOutcome{}, false
	}
	defer func() { _ = r.Close() }()
	r.SkipNewerVersions()
	rc, err := receipt.Compute(ctx, r, receipt.Options{})
	if err != nil || rc.Agent != agentName || !rc.Ended {
		return demoOutcome{}, false
	}
	out := demoOutcome{refused: rc.Refusals.Total}
	if rc.Files.Recorded {
		out.wrote, out.wroteKnown = len(rc.Files.Written), true
	}
	return out, true
}

// demoFinishedSentence is the guide's closing sentence for the demonstration run, from what the run did. It says only
// what the record says: a count that is not the one the demonstration is built to produce (one write allowed, one
// refused) is stated as it is, never rounded to the guide's story.
func demoFinishedSentence(o demoOutcome, known bool) string {
	const lead = "The demonstration run finished. "
	if !known {
		return lead + "What it did is in its record: tego receipt."
	}
	wrote := ""
	switch {
	case !o.wroteKnown:
	case o.wrote == 0:
		wrote = "It wrote no file. "
	case o.wrote == 1:
		wrote = "It wrote one file, which the rules allow. "
	default:
		wrote = fmt.Sprintf("It wrote %d files, which the rules allow. ", o.wrote)
	}
	switch {
	case o.refused == 0:
		return lead + wrote + "Tego refused nothing, though the demonstration tries one write outside the project: the record says why (tego receipt)."
	case o.refused == 1 && o.wroteKnown && o.wrote == 1:
		return lead + "It wrote one file, which the rules allow, and tried one write outside the project, which Tego refused. Both are in its record."
	case o.refused == 1:
		return lead + wrote + "Tego refused one action. It is in the record: tego receipt."
	}
	return lead + wrote + fmt.Sprintf("Tego refused %d actions. Every one is in the record: tego receipt lists them.", o.refused)
}
