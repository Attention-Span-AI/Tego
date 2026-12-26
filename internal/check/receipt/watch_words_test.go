// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"bytes"
	"strings"
	"testing"
)

// The record names a refused file watch by its system call (R36); the printed receipt says "watch", as the dashboard's
// rows do. The receipt's own field keeps the record's name.
func TestTextSaysWatchForARefusedFileWatch(t *testing.T) {
	rc := &Receipt{V: Version, Run: "r-x", Ended: true}
	rc.Refusals.Total = 1
	rc.Refusals.List = []Refusal{{Op: "inotify_add_watch", Target: "/p/.env", Rule: "fs.deny_read[.env]", Reason: "read-denied"}}
	var b bytes.Buffer
	if err := rc.Text(&b); err != nil {
		t.Fatal(err)
	}
	if out := b.String(); !strings.Contains(out, "watch /p/.env") || strings.Contains(out, "inotify") {
		t.Errorf("the receipt does not say watch:\n%s", out)
	}
	if rc.Refusals.List[0].Op != "inotify_add_watch" {
		t.Errorf("the field changed to %q", rc.Refusals.List[0].Op)
	}
}
