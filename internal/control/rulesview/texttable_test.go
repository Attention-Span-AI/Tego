// SPDX-License-Identifier: AGPL-3.0-only

package rulesview

import (
	"os"
	"path/filepath"
	"testing"
)

// Two spellings of one program (the name and its path on PATH) compile to one rule, so the fallback used when the
// copy does not compile counts one entry, named by the first spelling as the ledger names it.
func TestTextTableCountsTwoSpellingsOfOneProgramOnce(t *testing.T) {
	dir := t.TempDir()
	prog := filepath.Join(dir, "tool")
	if err := os.WriteFile(prog, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	rt := textTable(Lists{Exec: []string{"tool", prog, "other-not-installed"}})
	var names []string
	for _, r := range rt.Exec {
		names = append(names, r.RuleName())
	}
	want := []string{"exec[tool]", "exec[other-not-installed]"}
	if len(names) != len(want) || names[0] != want[0] || names[1] != want[1] {
		t.Fatalf("exec rules %v, want %v", names, want)
	}
}
