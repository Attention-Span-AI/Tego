// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/control/rules"
	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

const unlistedRun = "r-aaaa-0006-unlisted"

const unlistedContract = `version: 0
name: sre
command:
  - sh
exec:
  allow:
    - sh
    - kubectl get
tier: landlock
`

// writeUnlistedRun writes unlistedContract at contract and run's record in the ledger root: the run started in the
// contract's folder, and its line 1 is `kubectl set resources deployment/web --limits=memory=512Mi`, of the image at
// path, refused under exec.args[kubectl].
func writeUnlistedRun(t *testing.T, root, run, contract, path string) {
	t.Helper()
	if err := os.WriteFile(contract, []byte(unlistedContract), 0o600); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	evs := []*record.Event{
		ledgertest.Event(t, record.KindRunStart, record.RunStartPayload{Tier: "landlock", Capture: "off",
			ContractHash: strings.Repeat("0", 64), Command: []string{"sh"}, Cwd: filepath.Dir(contract), Kernel: "6", StopGrace: "1s",
			ContractSource: &record.ContractSource{Path: contract}}),
		ledgertest.Event(t, record.KindExec, record.ExecPayload{Path: path, ExecID: "x/1/1",
			Argv: []string{"kubectl", "set", "resources", "deployment/web", "--limits=memory=512Mi"}, CommandRule: "kubectl",
			CommandList: "unlisted", CommandVia: "name"}, func(e *record.Event) {
			e.Source, e.Rule, e.Verdict, e.Authority, e.Reason = record.SourceSeccomp, "exec.args[kubectl]", record.VerdictRefused,
				record.AuthorityRule, record.ReasonExecNotAllowed
			e.Attr = &record.Attribution{Confidence: "unattributed", Method: "none"}
		}),
	}
	var buf bytes.Buffer
	for i, e := range evs {
		e.Run, e.Seq, e.TS = run, uint64(i), t0.Add(time.Duration(i)*time.Second)
		if i > 0 {
			e.Prev = strings.Repeat("a", 64)
		}
		l, err := e.MarshalLine()
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(append(l, '\n'))
	}
	if err := os.MkdirAll(filepath.Join(root, run), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, run, "events.jsonl"), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestAllowNextTimeOnAnUnlistedCommand: a kubectl command the rules do not list was refused under exec.args[kubectl].
// Allow next time at This command previews and saves that command's entry in exec.allow, and says which command runs;
// at This program it says why an entry for the program would not allow it and saves nothing.
func TestAllowNextTimeOnAnUnlistedCommand(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	proj := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}
	contract := filepath.Join(proj, "agent.yaml")
	writeUnlistedRun(t, root, unlistedRun, contract, "/usr/local/bin/kubectl")
	s := newServer(t, root)
	s.cfg.Rules = &rules.Service{Ledger: root, Now: s.cfg.Now, Check: func(string, string, []byte) error { return nil }}
	c := login(t, s)
	target := "/runs/" + unlistedRun + "/lines/1"

	if body := do(s, "GET", target, "127.0.0.1:8484", c).Body.String(); !strings.Contains(body, "This command: kubectl set resources") {
		t.Fatalf("the line page offers no command scope:\n%s", body)
	}
	body := do(s, "GET", target+"?a=allow&cmd=1", "127.0.0.1:8484", c).Body.String()
	for _, want := range []string{"&#43;    - kubectl set resources # from run " + unlistedRun + " line #1",
		"kubectl set resources", "to run; other kubectl commands the rules do not list stay refused",
		"tego rule " + unlistedRun + " 1 --allow --command"} {
		if !strings.Contains(body, want) {
			t.Errorf("the preview lacks %q", want)
		}
	}
	if strings.Contains(body, "allow the program instead") {
		t.Errorf("the preview still sends the person to the program:\n%s", body)
	}
	if b, _ := os.ReadFile(contract); string(b) != unlistedContract {
		t.Fatal("the preview wrote the contract")
	}
	// This program: an entry for kubectl's path would not lift its command list; nothing is saved.
	own := "http://127.0.0.1:8484"
	if b := follow(t, s, c, post(s, target, url.Values{"a": {"allow"}, "csrf": {s.csrf}}, own, "", c)); !strings.Contains(b, "allow the command instead") {
		t.Errorf("the program scope does not say why:\n%s", b)
	}
	if b, _ := os.ReadFile(contract); string(b) != unlistedContract {
		t.Fatal("the program scope wrote the contract")
	}
	// It widens what the next run may do, so the person ticks that before it is saved.
	form := url.Values{"a": {"allow"}, "cmd": {"1"}, "csrf": {s.csrf}, "base": {baseOf(t, body)}, "ack": {ackIn(t, body)}}
	if b := follow(t, s, c, post(s, target, form, own, "", c)); !strings.Contains(b, "ev-saved") {
		t.Fatalf("POST: %s", b)
	}
	got, _ := os.ReadFile(contract)
	if !strings.Contains(string(got), "    - kubectl get\n    - kubectl set resources # from run "+unlistedRun+" line #1") ||
		strings.Contains(string(got), "    - kubectl\n") {
		t.Errorf("the contract is\n%s", got)
	}
	if w := do(s, "GET", target, "127.0.0.1:8484", c); w.Code != http.StatusOK {
		t.Errorf("the line page after the save: %d", w.Code)
	}
}
