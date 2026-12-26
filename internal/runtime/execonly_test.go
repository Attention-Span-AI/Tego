// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A program that is execute-only for the user (NixOS's setuid wrappers) fails Prepare with a message that says so.
func TestExplainPrepareExecuteOnlyProgram(t *testing.T) {
	old := canRead
	canRead = func(string) bool { return false } // the caller of the real case may not read it, whatever the uid of the test
	t.Cleanup(func() { canRead = old })
	p := filepath.Join(t.TempDir(), "sudo")
	if err := os.WriteFile(p, []byte("x"), 0o111); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o111); err != nil {
		t.Fatal(err)
	}
	base := fmt.Errorf("runtime: prepare landlock: landlock: ruleset build failed: reading %q: %w", p, &fs.PathError{Op: "open", Path: p, Err: syscall.EACCES})
	got := explainPrepare(base).Error()
	for _, want := range []string{base.Error(), "a program you may start but not read", "changes user", "Remove it from exec.allow"} {
		if !strings.Contains(got, want) {
			t.Errorf("message lacks %q:\n%s", want, got)
		}
	}
	if err := os.Chmod(p, 0o111|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	if got := explainPrepare(base).Error(); !strings.Contains(got, "a setuid program") {
		t.Errorf("a setuid file is not named as one:\n%s", got)
	}
}

// Any other failure is left as it was: a readable file, a missing one, and an error that is no permission error.
func TestExplainPrepareLeavesOtherErrors(t *testing.T) {
	old := canRead
	canRead = func(string) bool { return true }
	t.Cleanup(func() { canRead = old })
	readable := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(readable, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"a readable file": fmt.Errorf("w: %w", &fs.PathError{Op: "open", Path: readable, Err: syscall.EACCES}),
		"a missing file":  fmt.Errorf("w: %w", &fs.PathError{Op: "open", Path: readable + "-no", Err: syscall.EACCES}),
		"another errno":   fmt.Errorf("w: %w", &fs.PathError{Op: "open", Path: readable, Err: syscall.EIO}),
		"no path in it":   fmt.Errorf("plain"),
	} {
		if got := explainPrepare(err); got != err {
			t.Errorf("%s: changed to %v", name, got)
		}
	}
	if explainPrepare(nil) != nil {
		t.Error("nil")
	}
}
