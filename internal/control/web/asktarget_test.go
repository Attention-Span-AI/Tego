// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"bytes"
	"html"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/control/ledgerview"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
)

const (
	hostRun = "r-aaaaaaaa-0000000000015-hosted"
	// What the program asked for, and what a person reads: the host is the rule's.
	hostRule   = "net[tcp://api.example.com:443]"
	hostTarget = "192.0.2.7:443"
	hostWords  = "api.example.com:443 (192.0.2.7)"
)

// hostFixture is a live run with one answered and one waiting question about a connection to a host.
func hostFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	at := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	ask := func(id string) string {
		return `"ask_id":"` + id + `","ask_rule":"` + hostRule + `","op":"connect","target":"` + hostTarget + `"`
	}
	lines := []string{
		line(hostRun, "writer", 0, at, "run_start", `"tier":"landlock","command":["sh"],"cwd":"/p","record_minor":43`),
		line(hostRun, "writer", 1, at.Add(time.Second), "ask", ask("q-done")+`,"hold":"connect"`),
		line(hostRun, "writer", 2, at.Add(2*time.Second), "answer", ask("q-done")+`,"approved":true,"by":"uid:1000 pid:77","after_s":1`),
		line(hostRun, "writer", 3, at.Add(5*time.Second), "ask", ask("q-wait")+`,"hold":"connect"`),
	}
	if err := os.MkdirAll(filepath.Join(root, hostRun), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, hostRun, "events.jsonl"), []byte(strings.Join(lines, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	markLive(t, root, hostRun)
	return root
}

var (
	pageTag   = regexp.MustCompile(`<[^>]*>`)
	pageLabel = regexp.MustCompile(`aria-label="([^"]*)"`)
)

// TestEveryScreenNamesTheHostOfAConnection: a person decides about a host, and the program connects to an address. Every
// screen that shows such a question or its answer names both, to the eye and to a screen reader; only the box that shows
// the agent's own text and the record's own line have the address alone.
func TestEveryScreenNamesTheHostOfAConnection(t *testing.T) {
	s := newServer(t, hostFixture(t))
	c := login(t, s)
	for path, want := range map[string]struct {
		words int // at least
		exact int // places with the target as the agent named it
	}{
		"/":                             {2, 0}, // the banner and "Waiting on you"
		"/runs":                         {1, 0}, // the banner
		"/approvals":                    {3, 1}, // the queue, the card and "Answered recently"
		"/approvals?tab=history":        {1, 0},
		approvalURL(hostRun, "q-wait"):  {2, 1},
		"/runs/" + hostRun:              {4, 0}, // the banner and three rows
		"/runs/" + hostRun + "/receipt": {2, 0}, // the banner and "Times it asked you"
		"/logs":                         {4, 0}, // the banner and three rows
		"/runs/" + hostRun + "/lines/1": {4, 3}, // the banner, the question, its facts, its neighbours; the record's own line and field
		"/runs/" + hostRun + "/lines/2": {3, 3}, // ... the answer
		"/runs/" + hostRun + "/lines/3": {4, 3}, // ... the question that waits
		"/compare?a=" + hostRun + "&b=" + hostRun: {2, 0}, // the banner and the approval
	} {
		page := getRaw(t, s, c, path)
		text := html.UnescapeString(pageTag.ReplaceAllString(page, ""))
		if n := strings.Count(text, hostWords); n < want.words {
			t.Errorf("%s names the host %d times, want at least %d", path, n, want.words)
		}
		if alone := regexp.MustCompile(`.{0,80}`+regexp.QuoteMeta(hostTarget)).FindAllString(text, -1); len(alone) != want.exact {
			t.Errorf("%s shows the address alone %d times, want %d: %q", path, len(alone), want.exact, alone)
		}
		for _, label := range pageLabel.FindAllStringSubmatch(page, -1) {
			if strings.Contains(label[1], hostTarget) {
				t.Errorf("%s: a screen reader hears the address alone: %s", path, label[1])
			}
		}
	}

	pages, err := parsePages()
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	row := map[string]any{"Run": hostRun, "R": &ledgerview.Run{}, "Home": "", "V": map[string]any{
		"State": "pending", "AskID": "q-wait", "Op": "connect", "Rule": hostRule, "Target": hostTarget, "TS": time.Now()}}
	if err := pages["run"].ExecuteTemplate(&b, "hl-ask", withNumbers(row, countScopes{})); err != nil {
		t.Fatal(err)
	}
	if text := html.UnescapeString(pageTag.ReplaceAllString(b.String(), "")); !strings.Contains(text, hostWords) {
		t.Errorf("a run's highlights do not name the host: %s", text)
	}
	if rows := standingRowsOf([]askproto.StandingItem{{AskID: "q-wait", Kind: askproto.StandingAnswer, Approved: true, Op: "connect",
		Rule: hostRule, Target: hostTarget}}); len(rows) != 1 || !strings.Contains(rows[0].What, hostWords) {
		t.Errorf("the standing answers do not name the host: %+v", rows)
	}
}

// TestEveryTemplateNamesTheHost: a template that prints a target prints it through askTarget, or stands here with why not.
func TestEveryTemplateNamesTheHost(t *testing.T) {
	const (
		exact   = "the agent's own text, shown exactly"
		made    = "made with record.AskTargetWords in Go"
		verdict = "the target of a decision, whose rule stands beside it"
		group   = "what a group's lines have in common, as each line has it"
		entry   = "an entry of the contract, not a request"
	)
	want := map[string]struct {
		times int
		why   string
	}{
		`layout.tmpl {{$a.Target}}`:                                       {1, exact},
		`approvals.tmpl {{$a.Target}}`:                                    {1, exact},
		`layout.tmpl {{range requestParts .Band.Target}}`:                 {1, made},
		`layout.tmpl {{range requestParts .Wide.Target}}`:                 {1, made},
		`approvals.tmpl {{range requestParts $r.Phone.Target}}`:           {2, made},
		`approvals.tmpl {{.Answered.Target}}`:                             {1, made},
		`compare.tmpl {{.Target}}`:                                        {3, made},
		`compare.tmpl {{template "spv" (sp .Target $home)}}`:              {1, made},
		`event.tmpl {{cut (mask $e.Target) 600}}`:                         {1, verdict}, // a question's page has a sentence of its own
		`evfacts.tmpl {{$f.Target}}`:                                      {1, made},
		`guide-frame.tmpl {{.Target}}`:                                    {1, verdict},
		`logs.tmpl {{$full = mask .Target}}`:                              {1, verdict}, // of a program start
		`logs.tmpl {{mask .Target}}`:                                      {2, group},
		`logs.tmpl {{template "pw" (pathWords (mask .Target) .Home "")}}`: {1, group},
		`rules.tmpl {{$rl.Target}}`:                                       {1, entry},
		`rules.tmpl {{$x.Target}}`:                                        {1, entry},
		`rules.tmpl {{.Target}}`:                                          {1, entry},
		`run.tmpl {{.Target}}`:                                            {3, verdict}, // twice a refusal's, once a question's title
	}
	got := map[string]int{}
	action := regexp.MustCompile(`\{\{[^}]*\.Target\b[^}]*\}\}`)
	condition := regexp.MustCompile(`^\{\{-?\s*(else\s+)?if\b`)
	files, err := fs.Glob(assets, "templates/*.tmpl")
	if err != nil || len(files) == 0 {
		t.Fatalf("no templates: %v", err)
	}
	for _, file := range files {
		text, err := fs.ReadFile(assets, file)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range action.FindAllString(string(text), -1) {
			if !condition.MatchString(a) && !strings.Contains(a, "askTarget ") {
				got[filepath.Base(file)+" "+a]++
			}
		}
	}
	for _, a := range slices.Sorted(maps.Keys(got)) {
		if got[a] != want[a].times {
			t.Errorf("%s stands %d times, want %d: print a request's target as {{askTarget .Rule .Target}}, or say here why not", a, got[a], want[a].times)
		}
	}
	for a, w := range want {
		if got[a] == 0 {
			t.Errorf("%s (%s) is gone: take it off the list", a, w.why)
		}
	}
}
