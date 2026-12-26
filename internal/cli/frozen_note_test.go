// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"strings"
	"testing"

	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// The note that names the folders a deny_read lists at launch can hold a dozen paths. In a terminal it is broken at its
// spaces into short lines, each path whole; to a pipe or a file it stays the one line it was.
func TestFrozenNoteIsWrappedInATerminal(t *testing.T) {
	dirs := []string{"/", "/home", "/home/someone", "/home/someone/.config", "/home/someone/.local", "/home/someone/.cache",
		"/home/someone/projects", "/home/someone/projects/a-project", "/home/someone/projects/a-project/secrets",
		"/home/someone/.ssh", "/home/someone/.aws", "/home/someone/.gnupg", "/home/someone/.kube"}
	what := tegoruntime.FrozenNote(dirs, 0, "this run")
	var out bytes.Buffer
	startWarner(runOptions{}, config.Builtin(), nil, &out)(tegoruntime.WarnDenyReadFrozen, what)
	if got := strings.Count(strings.TrimSpace(out.String()), "\n"); got != 0 {
		t.Fatalf("to a buffer the note is one line, got %d breaks:\n%s", got, out.String())
	}
	atWidth(t, 80)
	out.Reset()
	startWarner(runOptions{}, config.Builtin(), nil, &out)(tegoruntime.WarnDenyReadFrozen, what)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 2 || len(lines) > 7 {
		t.Errorf("the note is %d lines, want a few:\n%s", len(lines), out.String())
	}
	if bad := tooWide(out.String(), 80); len(bad) > 0 {
		t.Errorf("lines wider than the terminal: %q", bad)
	}
	for _, d := range dirs {
		if !strings.Contains(out.String(), d+",") && !strings.Contains(out.String(), d+" once") {
			t.Errorf("path %q is not whole in the note:\n%s", d, out.String())
		}
	}
}
