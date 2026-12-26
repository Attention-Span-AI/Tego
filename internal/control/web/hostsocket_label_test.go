// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/ledgerview"
	"github.com/attention-span-ai/tego/internal/control/rulesview"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// Round ten, B7: the run page, the Refusals page and the detections page said "Host socket" and the address; the line
// page, tego events and the receipt said what the socket is. The rows carry it now.
func TestRowsNameWhatAHostSocketIs(t *testing.T) {
	const dst = "unix:/nix/var/nix/daemon-socket/socket"
	for name, e := range map[string]ledgerview.Event{
		"net line":     {Kind: "net", Rule: "host-sockets", Verdict: "deny", Target: dst, Raw: `{"proto":"unix","dst":"` + dst + `","what":"the Nix daemon (builds as root)"}`},
		"refused line": {Kind: "refused", Rule: "host-sockets", Verdict: "deny", Target: dst, Raw: `{"op":"connect","target":"` + dst + `"}`},
	} {
		want := "the Nix daemon"
		if got := rowRuleLabel(e, rulesview.Lists{}); !strings.HasPrefix(got, "Host socket: ") || !strings.Contains(got, want) {
			t.Errorf("%s: row label %q does not say what the socket is", name, got)
		}
		if got := ruleWord(e); !strings.HasPrefix(got, "Host socket: ") || !strings.Contains(got, want) {
			t.Errorf("%s: detection rule %q does not say what the socket is", name, got)
		}
	}
	refused := ledgerview.Event{Kind: "refused", Rule: "host-sockets", Target: "unix:/run/user/1000/docker.sock"}
	if got, want := hostSocketWhat(refused), agent.HostSocketWhat("/run/user/1000/docker.sock", "/run/user/1000"); got == "" || got != want {
		t.Errorf("a runtime-directory socket: %q, want %q", got, want)
	}
	// A contract with a net: section refuses the same socket as "unmatched": the row says what it is on that path too.
	const nscd = "unix:/var/run/nscd/socket"
	for name, e := range map[string]ledgerview.Event{
		"net line":     {Kind: "net", Rule: "unmatched", Verdict: "deny", Target: nscd, Raw: `{"proto":"unix","dst":"` + nscd + `","what":"the name-service cache (nscd)"}`},
		"refused line": {Kind: "refused", Rule: "unmatched", Verdict: "deny", Target: nscd, Raw: `{"op":"connect","target":"` + nscd + `"}`},
	} {
		if got := rowRuleLabel(e, rulesview.Lists{}); !strings.Contains(got, "name-service cache") {
			t.Errorf("unmatched %s: row label %q does not say what the socket is", name, got)
		}
	}
	for _, e := range []ledgerview.Event{
		{Kind: "refused", Rule: "host-sockets", Target: "unix:/tmp/not-known.sock"},
		{Kind: "refused", Rule: "unmatched", Target: "unix:/tmp/not-known.sock"},
		{Kind: "refused", Rule: "unmatched", Target: "203.0.113.9:443"},
	} {
		if got := rowRuleLabel(e, rulesview.Lists{}); strings.Contains(got, "Host socket: ") {
			t.Errorf("%+v: label %q names a socket the list does not", e, got)
		}
	}
}
