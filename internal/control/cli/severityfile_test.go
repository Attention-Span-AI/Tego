// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSeverityFileLivesBesideTheChainAnchor: the person's
// severity rules are kept in the folder of the chain anchor, which every run is refused writes to, and not under the user's
// config directory, where a contract that allowed a write could reorder a run's rows or turn the rules off. A file an
// earlier version kept in the config directory is copied there once (mode 0600), never over a file already there, and a
// file that is no regular file or is too large is not copied.
func TestSeverityFileLivesBesideTheChainAnchor(t *testing.T) {
	home, cfg := t.TempDir(), t.TempDir()
	anchor := filepath.Join(home, ".tego", "chain.log")
	if err := os.MkdirAll(filepath.Dir(anchor), 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(cfg, "tego", "severity.json")
	if err := os.MkdirAll(filepath.Dir(legacy), 0o700); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(home, ".tego", "severity.json")

	// Nothing kept before: the new place, with no file made.
	if got := severityFileIn(anchor, cfg); got != want {
		t.Fatalf("severity file %q, want %q", got, want)
	}
	if _, err := os.Lstat(want); err == nil {
		t.Fatal("a rules file was made from nothing")
	}
	// An earlier version's rules are copied once, 0600.
	if err := os.WriteFile(legacy, []byte(`{"rules":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := severityFileIn(anchor, cfg); got != want {
		t.Fatalf("severity file %q, want %q", got, want)
	}
	if b, err := os.ReadFile(want); err != nil || string(b) != `{"rules":[]}` {
		t.Fatalf("the copy: %q, %v", b, err)
	}
	if st, _ := os.Stat(want); st.Mode().Perm() != 0o600 {
		t.Errorf("the copy's mode is %v, want 0600", st.Mode().Perm())
	}
	// A file already there is never replaced.
	if err := os.WriteFile(legacy, []byte(`{"rules":["later"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	severityFileIn(anchor, cfg)
	if b, _ := os.ReadFile(want); string(b) != `{"rules":[]}` {
		t.Errorf("the copy was replaced: %q", b)
	}
	// A link where the earlier file was, or a file over 64 KiB, is not copied.
	other := t.TempDir()
	anchor2 := filepath.Join(other, "chain.log")
	if err := os.Remove(legacy); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(want, legacy); err != nil {
		t.Fatal(err)
	}
	severityFileIn(anchor2, cfg)
	if _, err := os.Lstat(filepath.Join(other, "severity.json")); err == nil {
		t.Error("a link was copied")
	}
	if err := os.Remove(legacy); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, make([]byte, 64<<10+1), 0o600); err != nil {
		t.Fatal(err)
	}
	severityFileIn(anchor2, cfg)
	if _, err := os.Lstat(filepath.Join(other, "severity.json")); err == nil {
		t.Error("an oversize file was copied")
	}
	// No anchor known, or none given: the earlier place, as before; no config directory either: none.
	if got := severityFileIn("", cfg); got != legacy {
		t.Errorf("without an anchor: %q, want %q", got, legacy)
	}
	if got := severityFileIn("", ""); got != "" {
		t.Errorf("without either: %q, want none", got)
	}
}
