// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"bytes"
	"context"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/rules"
)

const unreadNote = "Worded from the file, not from the compiled rules: the level of the next run is not known"

// notedAct is the rule service with the clause the compiled facts could not read added to each sentence of the plan.
type notedAct struct{ *rules.Service }

func (n notedAct) ActOn(ctx context.Context, r rules.ActReq) (*rules.ActPlan, error) {
	p, err := n.Service.ActOn(ctx, r)
	if p != nil {
		for i := range p.Sentences {
			p.Sentences[i].Note = unreadNote
		}
	}
	return p, err
}

// A sentence the rows could not word says so where a person reads it: on the event page and in the Change rules preview.
func TestASentenceWordedFromTheFileSaysSoOnTheEventPageAndThePreview(t *testing.T) {
	t.Parallel()
	s, c, _, _ := askServer(t)
	s.cfg.Rules = notedAct{s.cfg.Rules.(*rules.Service)}
	mustContain(t, "the event page", do(s, "GET", "/runs/"+actRun+"/lines/3?a=block&level=1", "127.0.0.1:8484", c).Body.String(),
		`<span class="soft ev-note">`+unreadNote+`</span>`)

	plan := &rules.ChangePlan{Ref: "00112233aabbccdd", Contract: "/p/agent.yaml", Agent: "demo", Base: "b2", Direction: "mixed", NeedsAck: true,
		Ack: "a1", Summary: "exec.allow -= cat", Diff: "-    - cat\n",
		Sentences: []rules.Sentence{{Before: "May run cat", After: "Cannot run cat", Direction: "mixed", Note: unreadNote}}}
	p, err := New(Config{Ledger: t.TempDir(), Port: port, Token: "tok123", Rules: &fakeChange{plan: plan}})
	if err != nil {
		t.Fatal(err)
	}
	trustPeer(p)
	body := do(p, "GET", "/rules/change/preview?c=00112233aabbccdd&base=b2&op=remove&key=exec.allow&v=cat", "127.0.0.1:8484", login(t, p)).Body.String()
	mustContain(t, "the preview", body, `<span class="soft">`+unreadNote+`</span>`)
}

// The saved page shows the clause too: what a person confirmed was worded from the file, and reads the same afterwards.
func TestTheSavedPageShowsTheClauseOfASentenceWordedFromTheFile(t *testing.T) {
	pages, err := parsePages()
	if err != nil {
		t.Fatal(err)
	}
	plan := &rules.ChangePlan{Agent: "Counter", Summary: "Remove git", Direction: "narrows",
		Sentences: []rules.Sentence{{Before: "May run git", After: "Cannot run git", Note: unreadNote}}}
	var b bytes.Buffer
	data := savedData{Contract: "/work/agent.yaml", Agent: "Counter", Applied: &rules.Applied{Plan: plan}, Headline: "Saved"}
	if err := pages["rules-saved"].ExecuteTemplate(&b, "content", page{L: map[string]*liveRegion{}, Data: data}); err != nil {
		t.Fatal(err)
	}
	mustContain(t, "the saved page", b.String(), `<span class="soft">`+unreadNote+`</span>`)
}
