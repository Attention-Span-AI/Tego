// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"strings"

	receiptspec "github.com/attention-span-ai/tego/pkg/spec/receipt"
)

// whyNoModels is the reason of the capture gap line a run writes when its contract declares no models[] endpoint
// (the runtime's derive.GapNoModels, which this side may not import).
const whyNoModels = "no-models"

// requireEndedRule is what --require-ended says it asks, beside the gaps that fail it.
const requireEndedRule = "--require-ended asks that the run ended and its record is whole: a protection level's stated " +
	"limit, a list cut at its cap and, for a contract with no models:, the token count do not count against it"

// endedGap reports whether the coverage gap g says the run's record is not whole. The coverage list is wider: it also
// says what a receipt cannot vouch for though nothing of the run went missing.
func (rc *Receipt) endedGap(g CoverageGap) bool {
	switch {
	case g.Class == receiptspec.ClassDeclaredTierLimit:
		return false // the level's own limit, the same for every run at it
	case g.Code == CodeTruncated:
		return false // the record holds every line; only the receipt's list stops
	case rc.noModels && (g.Code == CodeCaptureOff || g.Code == CodeModelTimeUnseen || g.Code == CodeCaptureGap):
		return false // there is no model whose tokens could be lost
	}
	return true
}

// coverageStep is --require-ended's coverage check of rc, the receipt computed from the record (nil when the facts
// check did not pass, so that the receipt's own gaps are not known to be the record's).
func coverageStep(complete bool, rc *Receipt) (result, why string) {
	if complete {
		return StepPass, "coverage.complete is true; this does not mean every action was observed"
	}
	if rc == nil {
		return StepFail, "incomplete: coverage.complete is false"
	}
	var failing, passing []string
	for _, g := range rc.Coverage.Gaps {
		name := g.Field + " (" + g.Code + ")"
		if rc.endedGap(g) {
			failing = append(failing, name+": "+g.Why)
		} else {
			passing = append(passing, name)
		}
	}
	if len(failing) == 0 {
		return StepPass, "coverage.complete is false only for what takes nothing from the record: " +
			strings.Join(passing, ", ") + "; this does not mean every action was observed"
	}
	return StepFail, "incomplete: coverage.complete is false: " + strings.Join(failing, "; ") + ". " + requireEndedRule
}
