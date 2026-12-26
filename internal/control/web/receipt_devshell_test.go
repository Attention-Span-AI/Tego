// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestTheRunPageShowsTheSameLineAsTheClosingLines: the Receipt tab of a run that changed the files a Nix dev shell is made from
// says so in a "Dev shell files" block, in the words the terminal's closing lines use (devnames.ShellLines); a run that changed
// none has no such block, and one whose record does not hold the writes it was allowed says it cannot say when its working
// folder holds a dev shell's file.
func TestTheRunPageShowsTheSameLineAsTheClosingLines(t *testing.T) {
	root := t.TempDir()
	const run, quiet = "r-aaaaaaaa-0000000000051-dsfile", "r-aaaaaaaa-0000000000052-dsnone"
	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	for _, id := range []string{run, quiet} {
		fs := func(seq int, payload string) string {
			return line(id, "a", seq, t0.Add(time.Duration(seq)*time.Second), "fs", `"verdict":"allow","rule":"fs.write[/w/]",`+payload)
		}
		changed := `"op":"open","path":"/w/proj/main.go","flags":65,"created":true`
		if id == run {
			changed = `"op":"rename","path":"/w/proj/.flake.tmp","path2":"/w/proj/flake.nix"`
		}
		finishRun(t, root, id,
			line(id, "a", 0, t0, "run_start", `"tier":"landlock","command":["./agent.sh"],"cwd":"/w/proj"`),
			fs(1, changed),
			line(id, "a", 2, t0.Add(2*time.Second), "run_end", `"reason":"exit","exit_code":0`))
	}
	s := newServer(t, root)
	page := func(id string) string {
		w := do(s, "GET", "/runs/"+id+"/receipt", "127.0.0.1:8484", login(t, s))
		if w.Code != 200 {
			t.Fatalf("receipt: %d %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	got := page(run)
	for _, want := range []string{"<h3>Dev shell files</h3>", "this run changed flake.nix in /w/proj. Your next `nix develop` or `nix-shell` there runs what they say, as you and outside Tego"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in the run's page", want)
		}
	}
	if strings.Contains(page(quiet), "Dev shell files") {
		t.Error("a run that changed no such file has the block")
	}
}

// TestTheRunPageSaysItCannotSayWhenTheRecordLostEvents: a run whose record lost some events and lists no change to a shell file
// has, in a folder that holds one, the cannot-say sentence in the Dev shell files block, and never nothing.
func TestTheRunPageSaysItCannotSayWhenTheRecordLostEvents(t *testing.T) {
	root, cwd := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(cwd, "flake.nix"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const lost, whole = "r-aaaaaaaa-0000000000053-dslost", "r-aaaaaaaa-0000000000054-dswhol"
	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	for _, id := range []string{lost, whole} {
		lines := []string{
			line(id, "a", 0, t0, "run_start", `"tier":"landlock","command":["./agent.sh"],"cwd":"`+cwd+`","capabilities":{"record.exec_open_connect":true}`),
			line(id, "a", 1, t0.Add(time.Second), "fs", `"verdict":"allow","rule":"fs.write[/w/]","op":"open","path":"`+cwd+`/main.go","flags":65,"created":true`),
		}
		if id == lost {
			lines = append(lines, line(id, "a", 2, t0.Add(2*time.Second), "gap", `"what":"record","why":"channel-full","count":3`))
		}
		lines = append(lines, line(id, "a", 3, t0.Add(3*time.Second), "run_end", `"reason":"exit","exit_code":0`))
		finishRun(t, root, id, lines...)
	}
	s := newServer(t, root)
	page := func(id string) string {
		w := do(s, "GET", "/runs/"+id+"/receipt", "127.0.0.1:8484", login(t, s))
		if w.Code != 200 {
			t.Fatalf("receipt: %d %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	got := page(lost)
	for _, want := range []string{"<h3>Dev shell files</h3>", "cannot say whether this run changed them (its record lost, or may have lost, some events)"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in the page of a run that lost events", want)
		}
	}
	if strings.Contains(page(whole), "Dev shell files") {
		t.Error("a run whose record is whole and changed no such file has the block")
	}
}

// TestTheRunPageHasNoDevShellBlockForAMissingReasonFile: the gap every root-level run writes (the agent got no reason file)
// lost no event, so a read-only run in a folder that holds a dev shell's file has no Dev shell files block for it; with a
// real loss in the same record the block says it cannot say, as for any lost event.
func TestTheRunPageHasNoDevShellBlockForAMissingReasonFile(t *testing.T) {
	root, cwd := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(cwd, "flake.nix"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const only, both = "r-aaaaaaaa-0000000000055-nrsolo", "r-aaaaaaaa-0000000000056-nrboth"
	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	for _, id := range []string{only, both} {
		lines := []string{
			line(id, "a", 0, t0, "run_start", `"tier":"cgroup","command":["./agent.sh"],"cwd":"`+cwd+`","capabilities":{"record.exec_open_connect":true}`),
			line(id, "a", 1, t0.Add(time.Second), "gap", `"what":"record","why":"reason-unavailable"`),
		}
		if id == both {
			lines = append(lines, line(id, "a", 2, t0.Add(2*time.Second), "gap", `"what":"record","why":"channel-full","count":3`))
		}
		lines = append(lines, line(id, "a", 3, t0.Add(3*time.Second), "run_end", `"reason":"exit","exit_code":0`))
		finishRun(t, root, id, lines...)
	}
	s := newServer(t, root)
	page := func(id string) string {
		w := do(s, "GET", "/runs/"+id+"/receipt", "127.0.0.1:8484", login(t, s))
		if w.Code != 200 {
			t.Fatalf("receipt: %d %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	if got := page(only); strings.Contains(got, "Dev shell files") || strings.Contains(got, "may have lost, some events") {
		t.Errorf("a run that lost nothing has the Dev shell files block:\n%s", got)
	}
	if got := page(both); !strings.Contains(got, "cannot say whether this run changed them (its record lost, or may have lost, some events)") {
		t.Error("a real loss beside the missing reason file no longer gives the cannot-say sentence")
	}
}
