// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"context"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/guide"
	"github.com/attention-span-ai/tego/internal/guide/guidetest"
)

// Item 9: the Agents page's first card says what its command does for the person, in one sentence, where the machine
// has not been checked; and there is no such card once the guide is done.
func TestPhoneLessAgentsNextCardInChrome(t *testing.T) {
	fresh := guidetest.Make(t, guidetest.Fresh)
	p := newPhoneLessRoot(t, Config{Guide: func(context.Context) guide.Inputs { return fresh.Inputs(t) }}, fresh.Ledger)
	p.eachTheme(t, "/agents", "agents-next", func(t *testing.T, tb *tab) {
		var m struct {
			Card    bool
			Text    string
			Command string
		}
		if err := jsonUnquote(tb.eval(t, `JSON.stringify((()=>{const c=document.querySelector('.ag-next');return {card:!!c&&c.checkVisibility(),text:c?.querySelector('p')?.textContent.trim()||'',command:c?.querySelector('code')?.textContent.trim()||''}})())`), &m); err != nil {
			t.Fatal(err)
		}
		if !m.Card || m.Command != "tego setup" {
			t.Fatalf("no next-step card with tego setup: %+v", m)
		}
		if strings.HasSuffix(m.Text, ":") || !strings.HasSuffix(m.Text, ".") || len(strings.Fields(m.Text)) > 22 || !strings.Contains(m.Text, "checks") || !strings.Contains(m.Text, "saves") {
			t.Errorf("the card does not say in a short sentence what the command does: %q", m.Text)
		}
	})
	done := guidetest.Make(t, guidetest.Finished)
	if err := guide.StoreCheck(done.Home, done.Probe); err != nil {
		t.Fatal(err)
	}
	q := newPhoneLessRoot(t, Config{Guide: func(context.Context) guide.Inputs { return done.Inputs(t) }}, done.Ledger)
	q.eachTheme(t, "/agents", "agents-done", func(t *testing.T, tb *tab) {
		if tb.eval(t, `[...document.querySelectorAll('.ag-next')].filter(e=>e.checkVisibility()).length`) != "0" {
			t.Error("the page shows a next-step card although the guide is done")
		}
	})
}
