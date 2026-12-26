// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// refusalKinds are the refused lines one run of TestRunBannerNamesEveryRefusal holds, each far enough from the
// others in time that no connection counts as sent next to a secret.
var refusalKinds = map[string]string{
	"connect": `"rule":"unmatched","reason":"net-not-allowed","op":"net","target":"203.0.113.9:443"`,
	"read":    `"rule":"fs.deny_read[/w/home/.ssh/]","reason":"read-denied","op":"open","target":"/w/home/.ssh/id_rsa"`,
	"exec":    `"rule":"exec.deny[0]","reason":"exec-not-allowed","op":"exec","target":"/usr/bin/curl"`,
	"write":   `"rule":"unmatched","reason":"write-outside-contract","op":"open","target":"/w/proj/held.txt"`,
}

// TestRunBannerNamesEveryRefusal: the run page's first line says what Tego refused, in one form for every kind
// ("Protected: 1 connection refused"), and keeps the all-clear for a run that refused nothing (issue 162).
func TestRunBannerNamesEveryRefusal(t *testing.T) {
	root := t.TempDir()
	t0 := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	cases := []struct {
		name  string
		kinds []string
		want  string
	}{
		{"connect", []string{"connect"}, "Protected: 1 connection refused"},
		{"connects", []string{"connect", "connect"}, "Protected: 2 connections refused"},
		{"read", []string{"read"}, "Protected: 1 secret read refused"},
		{"exec", []string{"exec"}, "Protected: 1 program start refused"},
		{"write", []string{"write"}, "Protected: 1 file action refused"},
		{"read and connect", []string{"read", "connect"}, "Protected: 1 secret read and 1 connection refused"},
		{"all four", []string{"read", "connect", "exec", "write"}, "Protected: 1 secret read, 1 connection, 1 program start and 1 file action refused"},
		{"none", nil, "No secret read or unexpected send recorded"},
	}
	for i, tc := range cases {
		run := fmt.Sprintf("r-aaaaaaaa-00000000001%02d-banner", i)
		lines := []string{line(run, "worker", 0, t0, "run_start", `"tier":"cgroup","command":["worker"],"cwd":"/w/proj","capabilities":{"record.reads_mmap_chmod":true},"reads_notified":{"notified":true,"why":"record-full"}`)}
		for j, k := range tc.kinds {
			lines = append(lines, line(run, "worker", j+1, t0.Add(time.Duration(20*(j+1))*time.Second), "refused", refusalKinds[k]))
		}
		lines = append(lines, line(run, "worker", len(tc.kinds)+1, t0.Add(time.Duration(20*(len(tc.kinds)+2))*time.Second), "run_end", `"reason":"exit","exit_code":0`))
		finishRun(t, root, run, lines...)
	}
	s := newServer(t, root)
	c := login(t, s)
	for i, tc := range cases {
		body := get(t, s, c, fmt.Sprintf("/runs/r-aaaaaaaa-00000000001%02d-banner", i))
		if want := `<p class="vt">` + tc.want + `</p>`; !strings.Contains(body, want) {
			i := strings.Index(body, `class="banner verdict`)
			t.Errorf("%s: want %q; the banner is\n%s", tc.name, want, body[max(i, 0):min(max(i, 0)+500, len(body))])
		}
		if len(tc.kinds) > 0 && strings.Contains(body, "No secret read or unexpected send") {
			t.Errorf("%s: the all-clear stands beside a refusal", tc.name)
		}
	}
}

// TestReceiptTabSaysWhichConnectionsWereRefused: the Connections block of the Receipt tab tells a connection that was
// made from an attempt that was refused (issue 162); a run that made its connections keeps the words it had.
func TestReceiptTabSaysWhichConnectionsWereRefused(t *testing.T) {
	root := t.TempDir()
	t0 := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	const refused, made = "r-aaaaaaaa-0000000000200-connrf", "r-aaaaaaaa-0000000000201-connok"
	start := `"tier":"cgroup","command":["worker"],"cwd":"/w/proj","capabilities":{"record.exec_open_net":true,"record.reads_mmap_chmod":true},"reads_notified":{"notified":true,"why":"record-full"}`
	finishRun(t, root, refused,
		line(refused, "worker", 0, t0, "run_start", start),
		line(refused, "worker", 1, t0.Add(time.Second), "refused", refusalKinds["connect"]),
		line(refused, "worker", 2, t0.Add(9*time.Second), "run_end", `"reason":"exit","exit_code":0`))
	finishRun(t, root, made,
		line(made, "worker", 0, t0, "run_start", start),
		line(made, "worker", 1, t0.Add(time.Second), "net", `"verdict":"allow","rule":"net.allow[203.0.113.7:443]","op":"connect","proto":"tcp","dst":"203.0.113.7:443"`),
		line(made, "worker", 2, t0.Add(9*time.Second), "run_end", `"reason":"exit","exit_code":0`))
	s := newServer(t, root)
	c := login(t, s)
	if b := get(t, s, c, "/runs/"+refused+"/receipt"); !strings.Contains(b, "<p>1 connection attempt to 1 place, refused.</p>") || strings.Contains(b, "1 connection to 1 place") {
		t.Errorf("the refused attempt reads as a connection that was made:\n%s", pageElement(t, b, "data-number", "run.receipt-connection-summary"))
	}
	if b := get(t, s, c, "/runs/"+refused+"/receipt"); !strings.Contains(b, "· 1 attempt · 1 listed place") || strings.Contains(b, "· 1 connection ·") {
		t.Errorf("the Connections heading counts a refused attempt as a connection:\n%s", b[strings.Index(b, "<h3>Connections"):][:200])
	}
	if b := get(t, s, c, "/runs/"+made+"/receipt"); !strings.Contains(b, "· 1 connection · 1 listed place") {
		t.Errorf("a connection that was made lost its heading:\n%s", b[strings.Index(b, "<h3>Connections"):][:200])
	}
	if b := get(t, s, c, "/runs/"+made+"/receipt"); !strings.Contains(b, "<p>1 connection to 1 place.</p>") {
		t.Errorf("a connection that was made lost its words:\n%s", pageElement(t, b, "data-number", "run.receipt-connection-summary"))
	}
}
