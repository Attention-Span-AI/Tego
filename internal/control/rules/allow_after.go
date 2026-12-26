// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"fmt"

	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// allowAfter reads the compiled rules at the places an "Always allow" of a read must open (the event's file and the
// folder the rule names), in the table after the entry is gone. The file's own reading has said the read goes ahead; the
// facts may only add a reason it does not (C1): a refusal or a question at any place stops it, and stop says which. A
// place the rows cannot say leaves the file's reading and unread says why; places no fact answers leave it too, for the
// reason in unanswered.
func allowAfter(facts []agentdiff.EntryFact, places []agentdiff.Place, unanswered string) (stop, unread string) {
	for _, pl := range places {
		var got *agentdiff.EntryFact
		for i := range facts {
			if facts[i].Entry == (agentdiff.Entry{}) && facts[i].Op == pl.Op && facts[i].At == pl.At {
				got = &facts[i]
				break
			}
		}
		if got == nil {
			unread = unanswered
			continue
		}
		switch got.After.Verdict {
		case agentdiff.Refuses:
			return stillWords("refuse", pl.At, got.After.By), ""
		case agentdiff.Asks:
			return stillWords("ask before", pl.At, got.After.By), ""
		case agentdiff.Unknown:
			unread = got.After.Why
		case agentdiff.Allows:
		}
	}
	return "", unread
}

// stillWords is why an allow would not allow: the compiled rules still verb the read of at, by the entry that decides it.
func stillWords(verb, at, by string) string {
	msg := fmt.Sprintf("nothing is proposed: Tego compiled the contract without that entry and the compiled rules still %s reading %s", verb, at)
	if by != "" {
		msg += " (the entry " + by + " decides it)"
	}
	return msg + ", so this would not allow it"
}
