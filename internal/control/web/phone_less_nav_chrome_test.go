// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"testing"

	"github.com/attention-span-ai/tego/internal/control/agents"
)

// Item 4: the bottom bar's five entries are the same on every page of a dashboard: Agents, Runs, Approvals, Logs and
// More where the Agents list is served (the installed dashboard), Overview in Agents' place where it is not.
func TestPhoneLessBarIsTheSameEverywhereInChrome(t *testing.T) {
	v := richAgentsView()
	for _, dash := range []struct {
		name string
		cfg  Config
		want string
	}{{"with the Agents list", Config{Agents: holdAgents(v)}, "Agents,Runs,Approvals,Logs,More"}, {"bare", Config{}, "Overview,Runs,Approvals,Logs,More"}} {
		p := newPhoneLessWith(t, dash.cfg)
		for _, pg := range phoneWalkPages(v) {
			t.Run(dash.name+"/"+pg.name, func(t *testing.T) {
				tb := p.open(t, pg.path, 390, "light")
				defer p.close(t, tb)
				got := tb.eval(t, `[...document.querySelectorAll('nav.side .nav > li')].filter(e=>e.getBoundingClientRect().width>0).map(e=>e.querySelector('.lbl')?.textContent).join(',')`)
				if got != `"`+dash.want+`"` {
					t.Errorf("the bottom bar is %s, want %s", got, dash.want)
				}
			})
		}
	}
}

// phoneWalkPages is the dashboard's pages that open without a form being filled first, by address.
func phoneWalkPages(v agents.View) []struct{ name, path string } {
	return []struct{ name, path string }{
		{"overview", "/"}, {"agents", "/agents"}, {"agent", v.Rows[0].URL}, {"runs", "/runs"}, {"run", "/runs/" + harmRun},
		{"run refusals", "/runs/" + harmRun + "/refusals"}, {"run processes", "/runs/" + harmRun + "/processes"},
		{"run receipt", "/runs/" + harmRun + "/receipt"}, {"run, ended", "/runs/" + cleanRun}, {"line", "/runs/" + harmRun + "/lines/1"},
		{"approvals", "/approvals"}, {"approval", "/approvals?run=" + harmRun + "&ask=ask-9"}, {"approvals history", "/approvals?tab=history"},
		{"logs", "/logs"}, {"contracts", "/rules"}, {"new contract", "/rules/new"}, {"detections", "/detections"},
		{"refusals by hour", "/refusals"}, {"this machine", "/machine"}, {"more", "/more"}, {"glossary", "/glossary"},
		{"severity", "/severity"}, {"compare", "/compare"}, {"compare two runs", "/compare?a=" + harmRun + "&b=" + cleanRun}, {"guide", "/guide"},
		{"stop a run", "/runs/" + harmRun + "/stop"}, {"investigate", "/runs/" + harmRun + "/investigate/1"}, {"logs by process", "/logs?group=process"},
		{"run lines", "/runs/" + harmRun + "/refusals?view=lines"},
	}
}
