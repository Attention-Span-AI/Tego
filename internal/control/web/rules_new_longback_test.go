// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/rules"
)

// staleSetup is the rule service whose create is always refused as stale (the reviewed destination changed).
type staleSetup struct{ SetupService }

func (staleSetup) CreateNew(context.Context, rules.NewReq, string) (*rules.Created, error) {
	return nil, rules.ErrStale
}

// TestRulesNewRefusalWithManyHostsIsAnsweredInPlace: a refused create goes back to the preview by a redirect whose
// address carries every field the form held, and the server reads at most 16 KiB of header (Go answers a longer
// request line 431): a list of 500 hosts made the way back a page that never loaded. A refusal whose way back
// would be that long is answered where it is, with the reason and the fields kept; a short one still redirects.
func TestRulesNewRefusalWithManyHostsIsAnsweredInPlace(t *testing.T) {
	f := newRulesFix(t)
	f.withSetup(t)
	f.s.cfg.Setup = staleSetup{f.s.cfg.Setup}
	gone := f.proj + "-does-not-exist"
	for _, tc := range []struct {
		name  string
		hosts int
		place bool
	}{{"a few hosts", 3, false}, {"a long list", 1500, true}} {
		t.Run(tc.name, func(t *testing.T) {
			var hosts []string
			for i := 0; i < tc.hosts; i++ {
				hosts = append(hosts, fmt.Sprintf("host-%d.example.com:443", i))
			}
			form := url.Values{"csrf": {f.s.csrf}, "dir": {gone}, "preset": {"no-secrets"}, "cmd": {"sh"}, "hosts": {strings.Join(hosts, ",")}}
			w := post(f.s, "/rules/new", form, own, "", f.c)
			loc := w.Header().Get("Location")
			switch {
			case !tc.place && (w.Code != http.StatusSeeOther || loc == ""):
				t.Fatalf("a short way back: %d, want a redirect:\n%s", w.Code, w.Body)
			case tc.place && w.Code == http.StatusSeeOther:
				t.Fatalf("a way back of %d bytes is a redirect (the server reads 16 KiB of header at most)", len(loc))
			case tc.place && w.Code != http.StatusUnprocessableEntity:
				t.Fatalf("the refusal answered in place: %d, want 422:\n%s", w.Code, w.Body)
			case tc.place && !strings.Contains(w.Body.String(), "Not created"):
				t.Errorf("the page does not say it was not created:\n%s", w.Body)
			case tc.place && !strings.Contains(w.Body.String(), "host-1499.example.com"):
				t.Errorf("the page lost the hosts typed:\n%s", w.Body)
			}
		})
	}
}
