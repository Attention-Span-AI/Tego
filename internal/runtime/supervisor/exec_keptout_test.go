// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestExecKeptOutIsRefusedUnderItsDeny (round eighteen on NixOS): exec.deny [cc1] beside package:gcc stopped the build,
// but the record read `refused seccomp exec-not-allowed unmatched exec .../cc1` at Basic, Plus and Max, because this
// loop decides the image floor itself (decideExec) and the kept-out rule lived only in decide's. A start of a file
// compile kept out because of a deny is refused under that deny here, by the path gcc starts it by and by where the walk
// lands through a link; any other unlisted file stays unmatched.
func TestExecKeptOutIsRefusedUnderItsDeny(t *testing.T) {
	dir := t.TempDir()
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		dir = r
	}
	cc1 := filepath.Join(dir, "libexec", "gcc", "x86_64-unknown-linux-gnu", "16.2.0", "cc1")
	other := filepath.Join(dir, "bin", "other")
	link := filepath.Join(dir, "bin", "cc1-link")
	for _, f := range []string{cc1, other} {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("\x7fELF"), 0o755); err != nil { //nolint:gosec // an executable fixture
			t.Fatal(err)
		}
	}
	if err := os.Symlink(cc1, link); err != nil {
		t.Fatal(err)
	}
	pol := testPolicy(nil, nil, nil)
	pol.Rules.Exec = []agent.ExecRule{{Raw: "/bin/sh", Path: "/bin/sh", Source: agent.ExecSourceAllow}}
	pol.Rules.ExecKeptOut = []agent.ExecKeptOut{{Path: cc1, Rule: "exec.deny[cc1]"}}
	l := &Loop{k: sysKernel{}}
	c := l.resolveExecEntries(&compiled{pol: pol})
	image := func(p string) execImage {
		t.Helper()
		fd, err := unix.Open(p, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd) //nolint:errcheck // a test descriptor
		img, err := describeImage(fd)
		if err != nil {
			t.Fatal(err)
		}
		return img
	}
	for _, tc := range []struct{ name, path, rule string }{
		{"cc1 by its store path, as gcc starts it", cc1, "exec.deny[cc1]"},
		{"cc1 through a link", link, "exec.deny[cc1]"},
		{"another unlisted file", other, ruleUnmatched},
	} {
		d := c.decideExec(tc.path, tc.path, image(tc.path), nil, ruleUnmatched)
		if d.verdict != record.VerdictRefused || d.rule != tc.rule {
			t.Errorf("%s: %s %s, want refused %s", tc.name, d.verdict, d.rule, tc.rule)
		}
	}
}
