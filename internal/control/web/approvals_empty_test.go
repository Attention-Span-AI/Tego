// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"strings"
	"testing"
)

// With nothing waiting the Approvals page says so once, in its empty state: not again in a line above it.
func TestApprovalsSaysNothingWaitingOnce(t *testing.T) {
	s := newServer(t, t.TempDir())
	c := login(t, s)
	got := pageText(t, do(s, "GET", "/approvals", "127.0.0.1:8484", c).Body.String())
	if n := strings.Count(got, "Nothing waiting"); n != 1 {
		t.Errorf("%q appears %d times, want 1:\n%s", "Nothing waiting", n, got)
	}
}
