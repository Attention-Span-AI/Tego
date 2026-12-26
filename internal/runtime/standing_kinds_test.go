// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestOnlyAPersonsAlwaysAnswersAreInTheSummary: a standing alternate file and a timeout's standing refusal (ask.on_timeout:
// refuse_always) are held by their run and are no person's "always": neither is in run_end.standing, and the next run keeps
// neither.
func TestOnlyAPersonsAlwaysAnswersAreInTheSummary(t *testing.T) {
	g := newWindowRig(t)
	first := g.mustRemember(rememberOpts{timeout: 300 * time.Millisecond, timeoutStands: true})
	person := first.ask(openReq("/srv/in/person.md"), true, true)
	stand := filepath.Join(t.TempDir(), "stand-in.md")
	if err := os.WriteFile(stand, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	altReq := openReq("/srv/in/alt.md")
	altReq.Alternates = ask.NewAlternateCheck(func(*ask.AlternateFile) (string, error) { return stand, nil })
	done := make(chan ask.Decision, 1)
	go func() {
		d, _ := first.r.askBroker.Request(context.Background(), altReq)
		done <- d
	}()
	var held string
	testutil.EventuallyErr(t, func() error {
		items, err := ask.ListFor(context.Background(), first.r.dir, os.Getpid())
		if err != nil || len(items) != 1 {
			return os.ErrNotExist
		}
		held = items[0].AskID
		return nil
	}, "the alternate's request is held")
	alt, err := ask.OpenAlternateFile(stand)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = alt.Close() }()
	if d, err := ask.AlternateFor(context.Background(), first.r.dir, os.Getpid(), held, alt, true); err != nil || d.Alternate == "" {
		t.Fatalf("the always alternate = %+v, %v", d, err)
	}
	<-done
	// A request nobody answers times out and leaves its standing refusal.
	if d, _ := first.r.askBroker.Request(context.Background(), openReq("/srv/in/silent.md")); d.Reason != ask.ReasonTimeout {
		t.Fatalf("the unanswered request = %+v, want a timeout", d)
	}
	kinds := map[string]int{}
	for _, a := range first.r.askBroker.Standing() {
		kinds[a.Kind]++
	}
	if kinds[askproto.StandingAnswer] != 1 || kinds[askproto.StandingAlternate] != 1 || kinds[askproto.StandingTimeout] != 1 {
		t.Fatalf("standing kinds %v, want one of each", kinds)
	}
	sum := first.r.standingSummary()
	if sum == nil || len(sum.Entries) != 1 || sum.Entries[0].AskID != person.AskID {
		t.Fatalf("the summary = %+v, want only the person's answer %s", sum, person.AskID)
	}
	first.end(g)
	second := g.mustRemember(rememberOpts{})
	for _, target := range []string{"/srv/in/alt.md", "/srv/in/silent.md"} {
		if d := second.use(openReq(target)); strings.HasPrefix(d.By, "standing:") {
			t.Fatalf("%s was answered by a standing answer in the next run: %+v", target, d)
		}
	}
}

// TestACredentialApprovalIsLeftOutOfTheSummary: an always allow of a rule that relaxes a built-in credential entry is not
// passed on, a refusal is, and the summary counts what it left out. A run whose relaxes did not reach the broker's options
// (the map filled from AskReadRelaxes) would pass the allow on and the next run would refuse the whole summary.
func TestACredentialApprovalIsLeftOutOfTheSummary(t *testing.T) {
	g := newWindowRig(t)
	first := g.mustRemember(rememberOpts{relaxes: []string{"fs.ask_read[0]"}})
	cred := openReq("/home/u/.ssh/id_ed25519")
	cred.Rule = "fs.ask_read[0]"
	first.ask(cred, true, true)
	refused := openReq("/home/u/.ssh/other")
	refused.Rule = "fs.ask_read[0]"
	first.ask(refused, false, true)
	first.ask(openReq("/srv/in/a.md"), true, true)
	sum := first.r.standingSummary()
	if sum == nil || len(sum.Entries) != 2 || sum.LeftOut.Credential != 1 {
		t.Fatalf("the summary = %+v, want the refusal and the plain allow, and one credential approval left out", sum)
	}
	for _, e := range sum.Entries {
		if e.Approved && e.Rule == "fs.ask_read[0]" {
			t.Fatalf("a credential approval is in the summary: %+v", e)
		}
	}
	first.end(g)
	second := g.mustRemember(rememberOpts{relaxes: []string{"fs.ask_read[0]"}})
	if d := second.use(openReq("/srv/in/a.md")); !d.Approved || !strings.HasPrefix(d.By, "standing:") {
		t.Fatalf("the plain allow did not carry beside a credential one: %+v", d)
	}
}

// TestARunThatKeepsNothingSaysWhy: a run whose approvals are root-only, or whose agent is root,
// keeps no answers and says so; one with a key and neither keeps them.
func TestARunThatKeepsNothingSaysWhy(t *testing.T) {
	g := newWindowRig(t)
	run := g.mustRemember(rememberOpts{root: true})
	not := run.gaps(record.GapStandingNotCarried)
	if len(not) != 1 || !strings.Contains(not[0].Standing.Detail, "root") {
		t.Fatalf("the not-carried gap of a root agent = %+v", not)
	}
	if run.r.runStartAskRemember() != "" || run.r.standingSummary() != nil {
		t.Fatal("a root agent's run kept answers")
	}
}
