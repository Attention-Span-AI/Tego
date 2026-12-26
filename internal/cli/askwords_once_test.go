// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/ask"
)

// TestAnAskLineSaysConnectOnce: where the kind of hold and the operation are one word, a line prints it once, and the
// ask id stays the second word of the list of every run.
func TestAnAskLineSaysConnectOnce(t *testing.T) {
	root := gcRoot(t)
	const id = "r-3f9c2a1b-0dllq06ts7400-k7m2pa"
	dir, broker := newCLIBrokerIn(t, root, id, func(ask.Event) error { return nil })
	go func() {
		_, _ = broker.Request(t.Context(), ask.Request{Op: "connect", Target: "192.0.2.1:443", Rule: "net[api.example.com:443]", Hold: "connect", PID: os.Getpid(), TID: os.Getpid()})
	}()
	askID := pendingAskID(t, id, dir)
	const what = " connect api.example.com:443 (192.0.2.1)"
	for _, tc := range []struct {
		args []string
		line string
	}{
		{[]string{"ask"}, id + " " + askID + what},
		{[]string{"ask", id}, askID + what},
		{[]string{"ask", id, askID}, askID + what},
	} {
		code, out, errs := run(t, tc.args...)
		first, _, _ := strings.Cut(out, "\n")
		if code != 0 || !strings.HasPrefix(first, tc.line) {
			t.Errorf("%v: exit %d line %q, want it to begin %q\nstderr %s", tc.args, code, first, tc.line, errs)
		}
	}
}
