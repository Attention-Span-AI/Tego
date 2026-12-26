// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// cargoNote is the cargo-target-missing diagnostic of a compile at tier, "" when there is none.
func cargoNote(t *testing.T, f *fixture, tier string) string {
	t.Helper()
	c := f.load("version: 0\nname: a\ncommand: [python]\ntier: " + tier + "\nfs:\n  write: [out/]\n")
	_, ds := f.compile(c)
	for _, d := range ds {
		if d.Code == CodeCargoTarget {
			return d.Message + " | " + d.Fix
		}
	}
	return ""
}

// A Cargo.toml in the launch folder and no target: the note at Plus and Max says what is refused, what to make, where,
// and when again; no CARGO_TARGET_DIR advice and no "once".
func TestCargoTargetNote(t *testing.T) {
	f := newFixture(t)
	f.file(filepath.Join(f.project, "Cargo.toml"), "[package]\nname = \"x\"\n", 0o644)
	for _, tier := range []string{"cgroup", "bpflsm"} {
		got := cargoNote(t, f, tier)
		for _, want := range []string{f.project, "Cargo.toml", "Plus and Max", "mkdir -p target", "workspace root", "whenever it is missing", "after cargo clean"} {
			if !strings.Contains(got, want) {
				t.Errorf("tier %s: the note lacks %q: %s", tier, want, got)
			}
		}
		if strings.Contains(got, "CARGO_TARGET_DIR") || strings.Contains(got, "once") {
			t.Errorf("tier %s: the note advises CARGO_TARGET_DIR or says once: %s", tier, got)
		}
	}
	if got := cargoNote(t, f, "landlock"); got != "" {
		t.Errorf("Basic allows the rename, yet: %s", got)
	}
}

// No note when there is a target, or no Cargo.toml.
func TestCargoTargetNoteIsOnlyWhereTheRenameWouldBeRefused(t *testing.T) {
	f := newFixture(t)
	if got := cargoNote(t, f, "bpflsm"); got != "" {
		t.Errorf("no Cargo.toml, yet: %s", got)
	}
	f.file(filepath.Join(f.project, "Cargo.toml"), "[package]\n", 0o644)
	if err := os.Mkdir(filepath.Join(f.project, "target"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := cargoNote(t, f, "bpflsm"); got != "" {
		t.Errorf("target is there, yet: %s", got)
	}
}
