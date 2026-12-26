// SPDX-License-Identifier: AGPL-3.0-only

package rule

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestNoSentenceShowsUnmatched: an event no rule names carries the record's word "unmatched", which a person took for a
// rule's name. What tego rule says of such an event uses words instead, and a named rule is still named.
func TestNoSentenceShowsUnmatched(t *testing.T) {
	refusedPayload := func(op, target string) record.RefusedPayload { return record.RefusedPayload{Op: op, Target: target} }
	for name, tc := range map[string]struct {
		event  *record.Event
		action Action
		want   string
	}{
		"a refused write": {ev(t, record.KindRefused, "", "unmatched", record.ReasonWriteOutsideContract, refusedPayload("open", "/p/proj/b.txt")),
			Block, "the write to /p/proj/b.txt was already refused (no rule allows it)"},
		"a refused program": {ev(t, record.KindRefused, "", "unmatched", record.ReasonExecNotAllowed, refusedPayload("exec", "/usr/bin/git")),
			Block, "running /usr/bin/git was already refused (no rule allows it)"},
		"a refused destination": {ev(t, record.KindRefused, "", "unmatched", record.ReasonNetNotAllowed, refusedPayload("connect", "203.0.113.9:443")),
			Block, "connecting to 203.0.113.9:443 was already refused (no rule allows it)"},
		"a refused read": {ev(t, record.KindRefused, "", "unmatched", record.ReasonReadDenied, refusedPayload("open", "/p/x/.env")),
			Allow, "the read of /p/x/.env was refused by the contract's default, which tego rule does not lift"},
		"a named rule": {ev(t, record.KindRefused, "", "fs.deny_read[../secrets/]", record.ReasonReadDenied, refusedPayload("open", "/p/secrets/.env")),
			Block, "the read of /p/secrets/.env was already refused (fs.deny_read[../secrets/])"},
	} {
		_, err := apply(t, tc.event, tc.action, false)
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "unmatched") {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}
