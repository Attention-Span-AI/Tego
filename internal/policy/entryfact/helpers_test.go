// SPDX-License-Identifier: AGPL-3.0-only

package entryfact

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// both says the tier of each table is the run's own.
var both = OwnTier{true, true}

// world is a project folder the contracts of one test are compiled in, offline, with the folders and programs the
// entries name made.
type world struct{ root string }

func newWorld(t *testing.T) *world {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"out/secret", "out/keep", "askme/sec", "a/x", "secret/z", "docs", "home", "profiles", "bin"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"secret/z/f", "a/x/f"} {
		if err := os.WriteFile(filepath.Join(root, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "bin", "cat"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return &world{root}
}

func (w *world) at(p string) string { return filepath.Join(w.root, p) }

// tryCompile is the table of a contract body at a tier, or why the text does not compile.
func (w *world) tryCompile(tier, body string) (*agent.RuleTable, error) {
	text := "version: 0\nname: t\ncommand: [sh]\ntier: " + tier + "\n" + body
	chain := &agent.ProfileChain{}
	c, _, err := agent.LoadBytes(filepath.Join(w.root, "agent.yaml"), []byte(text), chain)
	if err != nil {
		return nil, fmt.Errorf("load: %w\n%s", err, text)
	}
	m := config.Builtin()
	m.LedgerRoot.Value = filepath.Join(w.root, "ledger")
	rt, _, err := agent.Compile(c, m, agent.WithCwd(w.root), agent.WithHome(filepath.Join(w.root, "home")), agent.WithMountInfo(""), agent.Offline(), agent.WithPATH("/usr/bin:/bin"))
	if err != nil {
		return nil, fmt.Errorf("compile: %w\n%s", err, text)
	}
	return rt, nil
}

// compile is the table of a contract body at a tier; the test stops when the text does not compile.
func (w *world) compile(t *testing.T, tier, body string) *agent.RuleTable {
	t.Helper()
	rt, err := w.tryCompile(tier, body)
	if err != nil {
		t.Fatal(err)
	}
	return rt
}

// facts is Facts(old, new) of one entry, which must name exactly one place.
func (w *world) fact(t *testing.T, oldRT, newRT *agent.RuleTable, key, spelling string) agentdiff.EntryFact {
	t.Helper()
	got := Facts(oldRT, newRT, []agentdiff.Entry{{Key: key, Spelling: spelling}}, both)
	if len(got) != 1 {
		t.Fatalf("%s %s: %d facts, want one: %+v", key, spelling, len(got), got)
	}
	return got[0]
}

func sideIs(t *testing.T, what string, got agentdiff.Side, want agentdiff.Verdict, by string) {
	t.Helper()
	if got.Verdict != want || (by != "" && got.By != by) {
		t.Errorf("%s: %+v, want %s by %q", what, got, want, by)
	}
}
