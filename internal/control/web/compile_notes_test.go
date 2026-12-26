// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/rules"
)

const compileNote = "warning: exec: allow entry cat leads to /usr/bin/coreutils, one file of 3 names [exec-multicall]; fix: list such a file only where every program it holds may run"

// The preview of a change says what the compile says of the changed contract, whatever it is: "Cannot run head" beside a
// compile that notes the file holds head too would be a promise the next run breaks.
func TestPreviewSaysTheCompilesNotes(t *testing.T) {
	plan := &rules.ChangePlan{Ref: "00112233aabbccdd", Contract: "/p/agent.yaml", Agent: "demo", Base: "b2", Direction: "narrows",
		Summary: "exec.allow -= head", Diff: "-    - head\n",
		Sentences: []rules.Sentence{{Before: "May run head", After: "Cannot run head", Direction: "narrows"}},
		Notes:     []string{compileNote}}
	s, err := New(Config{Ledger: t.TempDir(), Port: port, Token: "tok123", Rules: &fakeChange{plan: plan}})
	if err != nil {
		t.Fatal(err)
	}
	trustPeer(s)
	c := login(t, s)
	target := "/rules/change/preview?c=00112233aabbccdd&base=b2&op=remove&key=exec.allow&v=head"
	body := do(s, "GET", target, "127.0.0.1:8484", c).Body.String()
	mustContain(t, "the preview", body, "What the compile says about this text", "[exec-multicall]", "Cannot run head")
	plan.Notes = nil
	if body = do(s, "GET", target, "127.0.0.1:8484", c).Body.String(); strings.Contains(body, "What the compile says") {
		t.Error("a preview with no notes has a notes section")
	}
}

// The free edit's Check says them too, from the real compile: on a machine whose programs are hard links of one file, a
// name in exec.allow admits every program the file holds, and the check says so.
func TestRawCheckSaysTheCompilesNotes(t *testing.T) {
	t.Parallel()
	f := newChangeFix(t)
	bin := filepath.Join(filepath.Dir(f.proj), "onefile-bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	one := filepath.Join(bin, "coreutils")
	if err := os.WriteFile(one, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sh", "git", "cat"} {
		if err := os.Link(one, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	f.svc.PATH = bin
	ref := f.ref(t, f.other)
	text := strings.Replace(readText(t, f.other), "allow: [sh]", "allow: [sh, cat]", 1)
	code, body := f.post(t, "/rules/change", url.Values{"mode": {"raw"}, "c": {ref.Ref}, "base": {ref.Base}, "step": {"check"}, "text": {text}})
	if code != http.StatusOK {
		t.Fatalf("check: %d %s", code, body)
	}
	mustContain(t, "the free edit's check", body, "It compiles", "What the compile says about this text", "exec-multicall")
}
