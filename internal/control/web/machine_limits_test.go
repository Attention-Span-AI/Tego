// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"html"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

var machineLimitRow = regexp.MustCompile(`<details class="machine-check"><summary><span class="check-name">[^<]*</span><span class="b b-neutral">([^<]*)</span></summary><div class="panel-body stack-sm"><p>([^<]*)</p><p class="detail-value mono">([^<]*)</p>`)

// TestMachineLimitsGiveNoDeadAdvice: a row a run did not have says something a person can act on. "ask" is off in
// every run whose rules ask for nothing (spec/backend/CAPABILITIES.md), so it is not called unavailable and no
// machine check is advised. In an edition with Basic alone, a row Basic never has sends nobody to a setup step; a row
// a newer kernel gives Basic keeps the advice.
func TestMachineLimitsGiveNoDeadAdvice(t *testing.T) {
	root := fixture(t)
	run := "r-aaaaaaaa-0000000000009-limits"
	t0 := time.Date(2026, 10, 25, 12, 4, 0, 0, time.UTC)
	finishRun(t, root, run,
		line(run, "a", 0, t0, "run_start", `"tier":"landlock","command":["./agent.sh"],"capabilities":{"ask":false,"fs.deny_chmod":false,"net.udp_by_port_kernel":false,"net.unix_abstract_scope":false,"gate.fs_open_completion":false}`),
		line(run, "a", 1, t0.Add(time.Second), "run_end", `"reason":"exit","exit_code":0`))
	s := newServer(t, root)
	c := login(t, s)

	const (
		check    = "Unavailable in this run|Run tego machine check and follow this check’s setup step before relying on it."
		asks     = "Not used in this run|A run waits for your approval only when its rules have something to ask you about. This says nothing against this machine."
		notHere  = "Unavailable in this run|This edition’s protection level, Basic, does not provide this check."
		rawTitle = "<dt>Capabilities off</dt>"
	)
	rows := func(t *testing.T) map[string]string {
		t.Helper()
		body := getRaw(t, s, c, "/machine")
		if !strings.Contains(body, rawTitle) || strings.Contains(body, "<dt>Unavailable</dt>") {
			t.Error("the record's list of rows that are off calls them unavailable, the ask row among them")
		}
		got := map[string]string{}
		for _, m := range machineLimitRow.FindAllStringSubmatch(body, -1) {
			got[m[3]] = html.UnescapeString(m[1]) + "|" + html.UnescapeString(m[2])
		}
		return got
	}
	was := backend.RebuildAdvice
	t.Cleanup(func() { backend.RebuildAdvice = was })
	for _, ed := range []struct {
		name, advice string
		chmod        string
	}{{"root levels", "rebuild", check}, {"Basic alone", "", notHere}} {
		t.Run(ed.name, func(t *testing.T) {
			backend.RebuildAdvice = ed.advice
			got := rows(t)
			for flag, want := range map[string]string{
				"ask": asks, "fs.deny_chmod": ed.chmod,
				"net.udp_by_port_kernel": check, "net.unix_abstract_scope": check, "gate.fs_open_completion": check,
			} {
				if got[flag] != want {
					t.Errorf("row %s reads %q, want %q", flag, got[flag], want)
				}
			}
		})
	}
}
