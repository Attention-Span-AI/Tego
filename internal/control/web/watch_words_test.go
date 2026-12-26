// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"testing"

	"github.com/attention-span-ai/tego/internal/control/ledgerview"
)

// A refused file watch is recorded by its system call (R36); a row of the pages says "watch". A refused fcntl under the
// signal's rule is no watch and keeps its name.
func TestRefusedFileWatchRowSaysWatch(t *testing.T) {
	for _, tc := range []struct{ op, rule, want string }{
		{"inotify_add_watch", "fs.deny_read[.env]", "watch"},
		{"fanotify_mark", "deny-read-watch", "watch"},
		{"fcntl", "fs.deny_read[.env]", "watch"},
		{"fcntl", "signal-scope", "fcntl"},
		{"open", "fs.deny_read[.env]", "open"},
	} {
		e := ledgerview.Event{Kind: "refused", Op: tc.op, Rule: tc.rule, Target: "/home/u/proj/.env"}
		if got := shownOp(e); got != tc.want {
			t.Errorf("%s under %s: a row says %q, want %q", tc.op, tc.rule, got, tc.want)
		}
	}
}
