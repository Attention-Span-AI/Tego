// SPDX-License-Identifier: AGPL-3.0-only

package draftcompile

import (
	"testing"
)

// A compile whose facts are not read in the time they have (a negative FactsWithin is no time at all) answers with its
// rows, digest and tier whole and says why the facts are missing; the same request with time answers with the facts.
func TestACompileThatCannotReadTheFactsInTimeAnswersWithoutThemAndSaysSo(t *testing.T) {
	req := factsRequest(t, "landlock", factsPinned, factsPinned+"  deny_read: [./secret/]\n", factsEntry)
	timely := compile(req)
	if timely.Error != "" || len(timely.Facts) != 1 || timely.FactsUnread != "" {
		t.Fatalf("with time: %q, %d facts, unread %q", timely.Error, len(timely.Facts), timely.FactsUnread)
	}
	req.FactsWithin = -1
	late := compile(req)
	if late.Error != "" || len(late.Facts) != 0 || len(late.PlaceFacts) != 0 || late.FactsUnread != FactsUnreadWhy {
		t.Fatalf("without time: %q, %d facts, unread %q", late.Error, len(late.Facts), late.FactsUnread)
	}
	if len(late.Rows) == 0 || late.Digest != timely.Digest || late.AfterTier != "landlock" || late.AfterTier != timely.AfterTier {
		t.Errorf("the comparison is not whole: %d rows, digest %q (%q), tier %q", len(late.Rows), late.Digest, timely.Digest, late.AfterTier)
	}
}
