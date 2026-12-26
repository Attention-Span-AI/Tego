// SPDX-License-Identifier: AGPL-3.0-only

package record

// liveChangeWords says what each live change did: the one sentence for a person's live block, lift, pause, resume, MCP
// tool switch or model route change. `tego status` (internal/check/gaps), the receipt and the dashboard's glossary
// (internal/control/linewords) all say it in these words.
var liveChangeWords = map[string]string{
	GapLiveBlockAdded:       "a live block was added",
	GapLiveBlockRemoved:     "a live block was removed",
	GapLiveBlockExpired:     "a live block's time ran out; it no longer refuses",
	GapLiveUnblockExpired:   "a live block's time off ran out; it refuses again",
	GapLiveUnblockHeld:      "a live block's time off is only partly in force: the kernel refuses some of what it lifts, for the interval the line gives",
	GapLiveUnblockHeldEnded: "a live block's time off is no longer held: the kernel stopped refusing what an earlier line said it kept refusing",
	GapLiveRuleLifted:       "a rule in the fence was allowed for now",
	GapLiveRuleRestored:     "a rule in the fence refuses again",
	GapLiveLiftExpired:      "an allowed rule's time ran out; it refuses again",
	GapLiveLiftRefused:      "a request to allow a rule was refused; nothing was loosened",
	GapRunPaused:            "the run was paused",
	GapRunResumed:           "the run was resumed",
	GapPauseFailed:          "a pause could not be put in force; the run kept running",
	GapResumeFailed:         "a resume could not be put in force; the run stays paused",
	GapMCPToolChanged:       "an MCP tool's rule was changed live",
	GapModelRouteChanged:    "a model endpoint's requests were sent to another approved backend",
	GapStandingCarried:      "the run began with the answers a person gave \"always\" to this agent's earlier run",
	GapStandingNotCarried:   "the run began with none of the answers given \"always\" in the agent's earlier run; the line says why",
	GapStandingForgotten:    "a person took back an answer given \"always\"; it no longer stands",
}

// LiveChangeWords is what a live change's why did, in words; false for a why that is not one.
func LiveChangeWords(why string) (string, bool) {
	w, ok := liveChangeWords[why]
	return w, ok
}

// LiveChangeWhys is every why LiveChangeWords has words for, so a test can hold a list of the live changes to it.
func LiveChangeWhys() []string {
	out := make([]string, 0, len(liveChangeWords))
	for why := range liveChangeWords {
		out = append(out, why)
	}
	return out
}

// priceGapWords says what each price gap means for the line that records it.
var priceGapWords = map[string]string{
	GapNoPriceTable:      "no price table was loaded, so the cost is not estimated",
	GapPriceTableVersion: "the price table is of a version this tego does not read, so the cost is not estimated",
	GapUnpricedModel:     "the price table has no price for a model the run used, so that model's cost is not estimated",
}

// PriceGapWords is what a price gap's why means, in words; false for a why that is not one.
func PriceGapWords(why string) (string, bool) {
	w, ok := priceGapWords[why]
	return w, ok
}

// UnprivilegedTierWords is the one sentence for the declared blind spot of an unprivileged tier (GapUnprivilegedTier),
// which every view says in these words: tego run's closing lines, tego session show and tego receipt, tego status and
// tego drift, the dashboard's run and receipt pages and its glossary, and the CI receipt (internal/check/gaps, TierBlind).
// It names the count that is short (the refusal count) and what lists the reads (--record full), and says nothing a record
// mode could make false: it holds at tier landlock and in an observe run, under record summary and off.
const UnprivilegedTierWords = "reads of protected or watched files are not listed one by one at this tier, so a read the rules refuse " +
	"may be missing from the refusal count (--record full lists them)"

// UnprivilegedTierObserveWords is UnprivilegedTierWords for an observe run (tier observe, `tego watch`): nothing is
// refused there, so the sentence says a read the rules would refuse. The record is the same line.
const UnprivilegedTierObserveWords = "reads of protected or watched files are not listed one by one at this tier, so a read the rules would refuse " +
	"may be missing from the refusal count (--record full lists them)"

// UnprivilegedTierLineWords is what a single gap line of GapUnprivilegedTier says in a list of lines (the dashboard's
// Logs row and glossary), where the run's tier is not at hand: the part of the sentence true of both tiers.
const UnprivilegedTierLineWords = "reads of protected or watched files are not listed one by one at this tier"

// NoReasonFileLineWords is what a gap line of GapReasonUnavailable says, in every view that lists the lines or builds the
// run's sentence for it (internal/check/gaps.ReasonUnavailableWords): the agent was not given the reasons for its refusals
// because no reason file could be made. It is no loss: every refusal is a line of the record.
const NoReasonFileLineWords = "the agent was not given the reasons for its refusals: no reason file could be made"
