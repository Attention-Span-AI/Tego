// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/askclient"
	"github.com/attention-span-ai/tego/internal/control/runact"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
)

func TestStandingRowsListAPersonsAnswersOnly(t *testing.T) {
	until := time.Now().Add(48 * time.Hour)
	rows := standingRowsOf([]askproto.StandingItem{
		{AskID: "q-" + strings.Repeat("a", 32), Kind: askproto.StandingAnswer, Approved: true, Op: "read", Target: "/srv/in/a.md", Run: "r-0123abcd-0123456789abc-abc123", At: time.Now(), Until: until},
		{AskID: "q-" + strings.Repeat("b", 32), Kind: askproto.StandingAnswer, Op: "read", Target: "/srv/in/b.md"},
		{AskID: "q-" + strings.Repeat("c", 32), Kind: askproto.StandingTimeout, Op: "read", Target: "/srv/other"},
		{AskID: "q-" + strings.Repeat("d", 32), Kind: askproto.StandingAlternate, Op: "open", Target: "/srv/alt"},
	})
	if len(rows) != 2 || !rows[0].Allowed || !strings.Contains(rows[0].Given, "kept until") || rows[1].Allowed || rows[1].Given != "given in this run" {
		t.Fatalf("rows = %+v: want the two answers, the first kept until its time", rows)
	}
}

// TestForgetThroughHandler: Forget and Forget all reach the broker call with the run and the id (none for all), as the
// person's own command, and the page the person returns to says what was taken back; both or neither is refused.
func TestForgetThroughHandler(t *testing.T) {
	old := forgetStanding
	t.Cleanup(func() { forgetStanding = old })
	var calls []string
	var via string
	forgetStanding = func(ctx context.Context, _, run, id string) (runact.Forgot, error) {
		calls = append(calls, run+" "+id)
		via = askclient.ViaOf(ctx)
		return runact.Forgot{Run: run, N: 3}, nil
	}
	s := newServer(t, fixture(t))
	c := login(t, s)
	tok := csrfOf(t, s, c, "/approvals")
	do := func(extra url.Values) string {
		v := url.Values{"csrf": {tok}, "run": {harmRun}}
		for k, vs := range extra {
			v[k] = vs
		}
		return follow(t, s, c, post(s, "/approvals/forget", v, own, own+"/approvals", c))
	}
	if b := do(url.Values{"ask": {testAsk}}); !strings.Contains(b, "Forgot that answer") {
		t.Errorf("forget one: %q", b)
	}
	if b := do(url.Values{"all": {"yes"}}); !strings.Contains(b, "Forgot 3 answers") {
		t.Errorf("forget all: %q", b)
	}
	if want := []string{harmRun + " " + testAsk, harmRun + " "}; strings.Join(calls, "|") != strings.Join(want, "|") || via != askproto.ViaDashboard {
		t.Errorf("calls %q via %q, want %q via the dashboard", calls, via, want)
	}
	n := len(calls)
	for name, extra := range map[string]url.Values{"neither": nil, "both": {"ask": {testAsk}, "all": {"yes"}}} {
		if b := do(extra); !strings.Contains(b, "Not done") || len(calls) != n {
			t.Errorf("%s: %q, %d calls", name, b, len(calls)-n)
		}
	}
	forgetStanding = func(context.Context, string, string, string) (runact.Forgot, error) {
		return runact.Forgot{}, askproto.ErrNotStanding
	}
	if b := do(url.Values{"ask": {testAsk}}); !strings.Contains(b, "does not stand any more") {
		t.Errorf("an answer that no longer stands: %q", b)
	}
	// A forget the page gave up on may still be done by the broker: the words say so and never that the answer stands.
	forgetStanding = func(context.Context, string, string, string) (runact.Forgot, error) {
		return runact.Forgot{}, context.DeadlineExceeded
	}
	if b := do(url.Values{"ask": {testAsk}}); !strings.Contains(b, "may still be taken back") || strings.Contains(b, "answers stand") {
		t.Errorf("a forget that got no reply in time: %q", b)
	}
}
