// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestIntegrationPathSearchOfARefusedProgramLeavesEveryTry (PW-7): env (the C library's search, whatever the shell is) finds a refused program under both
// /usr/bin and /bin tries each in turn and the launcher records one refused exec line per try. The record keeps both;
// the fold every count reads (internal/check/mirror, which the engine's tests may not import) takes the second as the
// first one's search when the two lines have one process, one rule, one bare argv[0] and the same arguments within MaxTryGap: the test holds the
// real lines to that.
func TestIntegrationPathSearchOfARefusedProgramLeavesEveryTry(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a root launcher's tiers record these lines differently; this row is the unprivileged landlock run")
	}
	for _, p := range []string{"/usr/bin/id", "/bin/id", "/usr/bin/env"} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("%s is not here: the search needs the program under both folders", p)
		}
	}
	t.Setenv("XDG_RUNTIME_DIR", privateTempDir(t))
	f := newFixture(t, `version: 0
name: ipathsearch
command: ["/bin/sh"]
tier: landlock
exec:
  deny: ["id"]
env:
  pass: ["PATH", "HOME"]
limits:
  pids: 128
`)
	res, err := Run(context.Background(), f.rt, []string{"/bin/sh", "-c", "/usr/bin/env PATH=/usr/bin:/bin id -u; exit 0"}, f.deps(t, nil))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit %d", res.ExitCode)
	}
	var tried []string
	var starts []*record.Event
	for _, e := range runDirs(t, f.root) {
		for _, ev := range events(t, e) {
			if ev.Kind != record.KindExec || ev.Verdict != record.VerdictRefused || ev.Rule != "exec.deny[id]" {
				continue
			}
			var p struct {
				Path string `json:"path"`
			}
			if err := ev.DecodePayload(&p); err != nil {
				t.Fatal(err)
			}
			tried = append(tried, p.Path)
			starts = append(starts, ev)
		}
	}
	// One command, two refused lines (here /bin is /usr/bin, so they are one file): what PW-7 says the counts show twice.
	if want := []string{"/usr/bin/id", "/bin/id"}; !slices.Equal(tried, want) {
		t.Fatalf("refused exec lines of one command %q, want one per directory tried %q", tried, want)
	}
	if len(starts) == 2 {
		argv := func(e *record.Event) []string {
			var p struct {
				Argv []string `json:"argv"`
			}
			if err := e.DecodePayload(&p); err != nil {
				t.Fatal(err)
			}
			return p.Argv
		}
		a, b := starts[0], starts[1]
		av, bv := argv(a), argv(b)
		const maxTryGap = 5_000_000_000 // internal/check/mirror.MaxTryGap, which the engine's tests may not import
		if a.PID != b.PID || a.PID == 0 || a.Rule != b.Rule || len(av) == 0 || len(bv) == 0 || av[0] != bv[0] || strings.Contains(av[0], "/") ||
			!slices.Equal(av[1:], bv[1:]) || b.MonoNS < a.MonoNS || b.MonoNS-a.MonoNS > maxTryGap {
			t.Errorf("the two tries are not one search by the fold's reading: pid %d and %d, rule %q and %q, argv %v and %v, %d ns apart",
				a.PID, b.PID, a.Rule, b.Rule, av, bv, int64(b.MonoNS)-int64(a.MonoNS)) //nolint:gosec // a test's clock readings
		}
	}
}
