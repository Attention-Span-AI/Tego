// SPDX-License-Identifier: AGPL-3.0-only

package events

import (
	"encoding/json"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The record names a refused file watch by its system call (R36); the table's detail says "watch", as the dashboard's
// rows and the receipt do. A signal's fcntl keeps its name.
func TestTheDetailSaysWatchForARefusedFileWatch(t *testing.T) {
	for _, tc := range []struct{ op, rule, want string }{
		{"inotify_add_watch", "fs.deny_read[.env]", "watch /p/.env"},
		{"fanotify_mark", "fs.deny_read[.env]", "watch /p/.env"},
		{"fcntl", "fs.deny_read[.env]", "watch /p/.env"},
		{"fcntl", "signal-scope", "fcntl /p/.env"},
	} {
		b, err := json.Marshal(record.RefusedPayload{Op: tc.op, Target: "/p/.env", Rule: tc.rule})
		if err != nil {
			t.Fatal(err)
		}
		if got := Summary(&record.Event{Kind: record.KindRefused, Rule: tc.rule, Payload: b}); got != tc.want {
			t.Errorf("%s under %s: the detail %q, want %q", tc.op, tc.rule, got, tc.want)
		}
	}
}
