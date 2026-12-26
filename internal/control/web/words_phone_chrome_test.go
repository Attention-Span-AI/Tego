// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

// The pages whose words grew, at a phone's width: a restart line with every option a record can list, Block now's
// five kinds, the search help, compared runs and answered requests with their day. Each fits in 360 px with its folds
// open. Run it by hand, through the box's memory slice:
//
//	go test -tags chrome -run TestGrownWordsFitAPhoneInChrome ./internal/control/web

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

func TestGrownWordsFitAPhoneInChrome(t *testing.T) {
	c := placeChrome(t)

	// A running run whose rules file changed since: the panel prints the line that starts it again.
	f := newRulesFix(t)
	ledgerFile := filepath.Join(f.root, rulesRunB, "events.jsonl")
	b, err := os.ReadFile(ledgerFile)
	if err != nil {
		t.Fatal(err)
	}
	options := make([]string, 16)
	for i := range options {
		options[i] = `"--a-long-option-of-tego-run-` + string(rune('a'+i)) + `=abcdefghijklmnop"`
	}
	with := strings.Replace(string(b), `"command":["sh"]`, `"command":["sh"],"start_options":[`+strings.Join(options, ",")+`]`, 1)
	if err := os.WriteFile(ledgerFile, []byte(with), 0o600); err != nil {
		t.Fatal(err)
	}
	guard := rulefile.DefaultGuard(f.root)
	cur, err := rulefile.Read(f.source, guard)
	if err != nil {
		t.Fatal(err)
	}
	next := strings.Replace(rulesSource, "  allow: [sh, git]\n", "  allow: [sh]\n", 1)
	if _, err := rulefile.Replace(context.Background(), guard, f.source, cur.SHA256, []byte(next), rulefile.Change{
		Via: "dashboard", Summary: "remove git", Sentences: []string{"Can run git → Cannot run git"}}); err != nil {
		t.Fatal(err)
	}
	rulesLive, rulesAddr, _ := liveServerConfig(t, Config{Ledger: f.root, Machine: &config.Machine{Home: f.home}}, 10*time.Second, 30*time.Second)
	rulesLive.cfg.Now = f.s.cfg.Now

	adj, _, _ := liveFenceServer(t)
	adjLive, adjAddr, _ := liveServer(t, adj.cfg.Ledger, 10*time.Second, 30*time.Second)
	adjLive.cfg.Rules, adjLive.cfg.Now = adj.cfg.Rules, adj.cfg.Now

	answered, _ := f3Server(t)
	answeredLive, answeredAddr, _ := liveServer(t, answered.cfg.Ledger, 10*time.Second, 30*time.Second)
	answeredLive.cfg.Now = func() time.Time { return f3Now.Add(72 * time.Hour) }

	for _, page := range []struct{ name, addr, path, has string }{
		{"restart line", rulesAddr, "/rules?run=" + rulesRunB, "--a-long-option-of-tego-run-p=abcdefghijklmnop -- sh"},
		{"block now", adjAddr, "/runs/" + adjRun, "Changes to"},
		{"search help", adjAddr, "/logs", "-path:"},
		{"compare", answeredAddr, "/compare?a=" + f3DoneRun + "&b=" + f3LateRun, "Started"},
		{"waiting and answered", answeredAddr, "/approvals", "Waiting for your answer"},
		{"history", answeredAddr, "/approvals?tab=history", "Oct 27 08:06"},
	} {
		t.Run(page.name, func(t *testing.T) {
			tb := sweepTab(t, c, t.Name(), 360, 800, "light")
			defer c.call(t, "", "Target.closeTarget", map[string]any{"targetId": tb.target})
			c.call(t, tb.session, "Page.navigate", map[string]any{"url": "http://" + page.addr + page.path + func() string {
				if strings.Contains(page.path, "?") {
					return "&t=tok123"
				}
				return "?t=tok123"
			}()})
			tb.until(t, "the page", `document.readyState === "complete" && !!document.querySelector("main h1")`)
			tb.eval(t, `document.querySelectorAll("main details").forEach(function (d) { d.open = true; })`)
			if tb.eval(t, `document.querySelector("main").textContent.indexOf(`+jsString(page.has)+`) >= 0`) != "true" {
				t.Fatalf("the page does not show %q: %.600s", page.has, tb.eval(t, `document.querySelector("main").textContent`))
			}
			if tb.eval(t, `document.documentElement.scrollWidth <= document.documentElement.clientWidth`) != "true" {
				t.Errorf("sideways scroll: %s; past the edge: %s",
					tb.eval(t, `document.documentElement.scrollWidth + " in " + document.documentElement.clientWidth`),
					tb.eval(t, `Array.prototype.filter.call(document.querySelectorAll("main *"), function (e) { return e.getBoundingClientRect().right > 361; }).slice(0, 5).map(function (e) { return e.tagName + "." + e.className; }).join(" ")`))
			}
		})
	}
}
