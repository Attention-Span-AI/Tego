// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// orderedFamilies are changes of a tool list, a request list and a lookup list, each from the looser text to the
// stricter one, with what the page says of the way there and of the way back.
var orderedFamilies = []struct {
	name, family, loose, strict string
	there, back                 string
}{
	{"a tool refused", "MCP",
		"mcp: [{name: github, url: \"https://mcp.example.com/\", tools: {allow: [get_issue, delete_repo]}}]\n",
		"mcp: [{name: github, url: \"https://mcp.example.com/\", tools: {allow: [get_issue]}}]\n",
		"Tools of its MCP servers: the next run may do less than before (no longer: Call the tool delete_repo of the server github)",
		"Tools of its MCP servers: the next run may do more than before (Call the tool delete_repo of the server github)"},
	{"a request path gone", "HTTP",
		"capture: forwarder\nmodels: [{provider: openai, host: api.example, port: 443}]\nnet: {allow: [], http: [{host: api.example, allow: [/v1, /files], methods: [POST]}]}\n",
		"capture: forwarder\nmodels: [{provider: openai, host: api.example, port: 443}]\nnet: {allow: [], http: [{host: api.example, allow: [/v1], methods: [POST]}]}\n",
		"Web requests to its models' hosts: the next run may do less than before (no longer: Send POST requests to api.example:443 under /files)",
		"Web requests to its models' hosts: the next run may do more than before (Send POST requests to api.example:443 under /files)"},
	{"a name gone", "DNS",
		"net: {allow: [], dns: {mode: broker, allow: [a.example, b.example]}}\n",
		"net: {allow: [], dns: {mode: broker, allow: [a.example]}}\n",
		"Names it may look up: the next run may do less than before (no longer: Look up the name b.example)",
		"Names it may look up: the next run may do more than before (Look up the name b.example)"},
}

func TestThePreviewNamesTheToolTheRequestAndTheName(t *testing.T) {
	for _, tc := range orderedFamilies {
		t.Run(tc.name, func(t *testing.T) {
			for _, way := range []struct{ now, next, direction, words string }{
				{tc.loose, tc.strict, "narrows", tc.there}, {tc.strict, tc.loose, "widens", tc.back},
			} {
				p := newRealPlan(t, way.now, way.next)
				if p.Err != "" {
					t.Fatalf("refused: %s", p.Err)
				}
				if want := (FamilyChange{Family: tc.family, Words: way.words, Direction: way.direction}); len(p.Families) != 1 || p.Families[0] != want {
					t.Errorf("got %+v, want %+v alone", p.Families, want)
				}
			}
		})
	}
}

// TestAnUndoOfANewlyOrderedFamily: the undo is the one place where the order of these families decides a question. One
// that takes a tool, a request or a name away asks nothing, and one that gives it back asks.
func TestAnUndoOfANewlyOrderedFamily(t *testing.T) {
	for _, tc := range orderedFamilies {
		for _, way := range []struct {
			name, now, next string
			asks            bool
		}{{"gives it back", tc.loose, tc.strict, true}, {"takes it away", tc.strict, tc.loose, false}} {
			t.Run(tc.name+": the undo "+way.name, func(t *testing.T) {
				f := realFixture(t)
				writeFile(t, f.contract, directionHead+way.now)
				c := f.ref(t, f.contract)
				e, err := f.s.writer().Replace(t.Context(), f.contract, c.Base, []byte(directionHead+way.next), rulefile.Change{Via: Via, Direction: "mixed"})
				if err != nil {
					t.Fatal(err)
				}
				if got := undoNeedsAck(t, f, e.ID); got != way.asks {
					t.Errorf("the undo asks: %v, want %v", got, way.asks)
				}
			})
		}
	}
}

// TestThePreviewOfAFolderThatGoes: a folder leaves the rules, and it holds files Tego refuses to write there. Taking away
// one the agent asks about allows less, asks for nothing and says nothing of those files. Taking away one it may write
// in opens what a run refuses only beneath such an entry, and the preview says that and no write.
func TestThePreviewOfAFolderThatGoes(t *testing.T) {
	f := realFixture(t)
	for _, name := range []string{"app/.vscode/tasks.json", "app/.bashrc", "keep/f"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(f.proj, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(f.proj, name), "x")
	}
	for _, tc := range []struct {
		name, now        string
		edit             Edit
		direction        string
		needsAck         bool
		families, allows []string
	}{
		{"a folder to ask in", "fs:\n  write: [./keep/]\n  ask: [./app/, ./keep/f]\n", Edit{"remove", "fs.ask", "./app/"}, "narrows", false, []string{"filesystem approvals"}, nil},
		{"the last folder to ask in", "fs:\n  write: [./keep/]\n  ask: [./app/]\n", Edit{"remove", "fs.ask", "./app/"}, "narrows", false, []string{"filesystem approvals", "approval configuration"}, nil},
		{"a folder to write in", "fs:\n  write: [./keep/, ./app/]\n", Edit{"remove", "fs.write", "./app/"}, "mixed", true, []string{"filesystem", "filesystem protection"},
			[]string{"Change the mode, owner or attributes of app/.bashrc (it was refused)", "Change the mode, owner or attributes of app/.vscode (it was refused)"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := f.plan(t, tc.now, tc.edit)
			if p.Err != "" {
				t.Fatalf("refused: %s", p.Err)
			}
			var families, allows []string
			for _, c := range p.Families {
				families = append(families, c.Family)
			}
			for _, a := range p.NewlyAllows {
				allows = append(allows, strings.ReplaceAll(a, f.proj+"/", ""))
			}
			if p.Direction != tc.direction || p.NeedsAck != tc.needsAck || !slices.Equal(families, tc.families) || !slices.Equal(allows, tc.allows) {
				t.Errorf("direction %s, ack %v, families %q, newly allowed %q; want %s, %v, %q, %q", p.Direction, p.NeedsAck, families, allows, tc.direction, tc.needsAck, tc.families, tc.allows)
			}
		})
	}
}

// TestFamilyWordsNameThreeAndCountTheRest: each way names at most three things, and an aside about the rules before the
// change is not said of what they lost.
func TestFamilyWordsNameThreeAndCountTheRest(t *testing.T) {
	four := []string{"a", "b", "c", "d"}
	for _, tc := range []struct {
		name string
		row  agentdiff.Result
		want string
	}{
		{"narrowed", agentdiff.Result{Direction: agentdiff.Narrowed, NoLongerAllowed: four}, "Names it may look up: the next run may do less than before (no longer: a; b; c; and 1 more)"},
		{"widened", agentdiff.Result{Direction: agentdiff.Widened, NewlyAllowed: four}, "Names it may look up: the next run may do more than before (a; b; c; and 1 more, listed under This will newly allow)"},
		{"both", agentdiff.Result{Direction: agentdiff.Widened, Swapped: true, NewlyAllowed: four[:1], NoLongerAllowed: four[1:2]}, "Names it may look up: the next run may do more than before (a), and less (no longer: b)"},
		{"an aside about before", agentdiff.Result{Direction: agentdiff.Narrowed, NoLongerAllowed: []string{"Call the tool x of the server y after asking (it was refused)"}},
			"Names it may look up: the next run may do less than before (no longer: Call the tool x of the server y after asking)"},
		{"nothing named", agentdiff.Result{Direction: agentdiff.Narrowed}, "Names it may look up: the next run may do less than before"},
	} {
		tc.row.Family = "DNS"
		if got := familyChanges([]agentdiff.Result{tc.row}); len(got) != 1 || got[0].Words != tc.want {
			t.Errorf("%s: got %+v, want %q", tc.name, got, tc.want)
		}
	}
}
