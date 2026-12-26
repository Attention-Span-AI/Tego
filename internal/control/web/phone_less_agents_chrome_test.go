// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"encoding/json"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/agents"
)

// phoneLessSameNames is the Agents list with three rows a person cannot tell apart by name: two named bash, from
// different projects and contracts, and one named sh with neither.
func phoneLessSameNames() agents.View {
	v := richAgentsView()
	one, two, three := v.Rows[0], v.Rows[0], v.Rows[1]
	one.ID, one.Name, one.Agent.Name, one.Agent.Folder, one.Agent.ContractPath = "agent-a", "bash", "bash", "/work/storefront", "/work/storefront/deploy.yaml"
	two.ID, two.Name, two.Agent.Name, two.Agent.Folder, two.Agent.ContractPath = "agent-b", "bash", "bash", "/work/billing-api", "/work/billing-api/agent.yaml"
	three.ID, three.Name, three.Agent.Name, three.Agent.Folder, three.Agent.ContractPath = "agent-c", "sh", "sh", "", ""
	three.Agent.Command = "/bin/sh"
	for _, r := range []*agents.Row{&one, &two, &three} {
		r.URL = "/agents/" + r.ID
	}
	v.Rows = []agents.Row{one, two, three}
	return v
}

// Item 7: rows of one name are told apart by a second, quieter line: the contract's file name and the project
// folder's last part, from what the row already holds.
func TestPhoneLessAgentRowsAreToldApartInChrome(t *testing.T) {
	p := newPhoneLess(t, phoneLessSameNames())
	p.eachTheme(t, "/agents", "agents", func(t *testing.T, tb *tab) {
		var m struct {
			Rows []struct {
				Name, Sub           string
				NameSize, SubSize   float64
				NameColor, SubColor string
				SubAfterName        bool
			}
		}
		if err := jsonUnquote(tb.eval(t, `JSON.stringify({rows:[...document.querySelectorAll('.ag-row')].map(r=>{const n=r.querySelector('.ag-nm'),s=r.querySelector('.ag-sub'),vis=s&&s.checkVisibility();return {name:n.textContent.trim(),sub:vis?s.textContent.trim():'',nameSize:parseFloat(getComputedStyle(n).fontSize),subSize:vis?parseFloat(getComputedStyle(s).fontSize):0,nameColor:getComputedStyle(n).color,subColor:vis?getComputedStyle(s).color:'',subAfterName:vis&&!!(n.compareDocumentPosition(s)&Node.DOCUMENT_POSITION_FOLLOWING)&&s.getBoundingClientRect().top>=n.getBoundingClientRect().bottom-1}})})`), &m); err != nil {
			t.Fatal(err)
		}
		if len(m.Rows) != 3 {
			t.Fatalf("%d rows, want 3", len(m.Rows))
		}
		seen := map[string]string{}
		for _, r := range m.Rows {
			if r.Sub == "" {
				t.Errorf("row %q has no second line", r.Name)
				continue
			}
			if r.SubSize >= r.NameSize || r.SubColor == r.NameColor || !r.SubAfterName {
				t.Errorf("the second line of %q is not quieter and below the name: %+v", r.Name, r)
			}
			if other, dup := seen[r.Name+"|"+r.Sub]; dup {
				t.Errorf("two rows named %q say the same second line %q (%s)", r.Name, r.Sub, other)
			}
			seen[r.Name+"|"+r.Sub] = r.Sub
		}
		if tb.eval(t, `document.documentElement.scrollWidth<=innerWidth`) != "true" {
			t.Error("the list scrolls sideways")
		}
	})
}

// jsonUnquote reads the value of an evaluation that returned JSON.stringify's text: the evaluation gives that text as a
// JSON string, which holds the document.
func jsonUnquote(evaluated string, into any) error {
	var text string
	if err := json.Unmarshal([]byte(evaluated), &text); err != nil {
		return err
	}
	return json.Unmarshal([]byte(text), into)
}
