// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// sceneFactory is pauseSceneTools' shape: a scene for an agent script, the contract's fs: lines and the tools it runs.
type sceneFactory func(t *testing.T, fsExtra func(string) string, topExtra, script string, tools ...string) *askReadScene

// nestedHooksRefused runs an agent that writes a hook into a repository nested in the write entry and goes on. The
// write entry out/ holds a .git directory of its own, whatever it holds, and out/lib/inner is a repository beneath it:
// the hook's write is refused under out/lib/inner/.git/hooks, nothing is written there, and the rest of the agent runs.
func nestedHooksRefused(t *testing.T, scene sceneFactory) {
	gitAt := func(t *testing.T, dir string, whole bool) {
		t.Helper()
		git := filepath.Join(dir, ".git")
		if err := os.MkdirAll(git, 0o755); err != nil {
			t.Fatal(err)
		}
		if !whole {
			return
		}
		for _, d := range []string{"objects", "refs", "hooks"} {
			if err := os.Mkdir(filepath.Join(git, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for name, body := range map[string]string{"HEAD": "ref: refs/heads/main\n", "config": "[core]\n"} {
			if err := os.WriteFile(filepath.Join(git, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range []struct {
		name  string
		whole bool
	}{
		{"git's folder at the entry's root, layout 1", true},
		{"git's folder at the entry's root, layout 2", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := scene(t, func(string) string { return "" }, "",
				"#!/bin/sh\necho x > out/lib/inner/.git/hooks/pre-commit\necho done > out/done\n")
			gitAt(t, s.f.out, c.whole)
			inner := filepath.Join(s.f.out, "lib", "inner")
			gitAt(t, inner, true)
			agentOwnsTree(t, s.f.out)
			evs := s.runToEnd(t)
			hook := filepath.Join(inner, ".git", "hooks", "pre-commit")
			if _, err := os.Lstat(hook); !os.IsNotExist(err) {
				t.Errorf("the agent wrote the nested repository's hook %s: %v", hook, err)
			}
			if got := s.out("done"); got != "done\n" {
				t.Errorf("the agent did not run on past the refused hook: out/done %q", got)
			}
			rule := "fs.deny_write[" + filepath.Join(inner, ".git", "hooks") + "]"
			refused := false
			for _, e := range evs {
				if e.Kind == record.KindFS && e.Verdict == record.VerdictRefused && strings.Contains(e.Rule, rule) {
					refused = true
				}
			}
			if !refused {
				t.Errorf("no refused fs line under %s", rule)
			}
		})
	}
}

// TestIntegrationDenyWriteNestedRepositoryHooks is nestedHooksRefused at tier landlock, where the supervisor refuses
// the write (R15c).
func TestIntegrationDenyWriteNestedRepositoryHooks(t *testing.T) {
	nestedHooksRefused(t, pauseSceneTools)
}

// TestRootDenyWriteNestedRepositoryHooks is nestedHooksRefused from a root launcher at tier cgroup and at tier bpflsm,
// where the decision plane refuses the write.
func TestRootDenyWriteNestedRepositoryHooks(t *testing.T) {
	needRootLauncher(t)
	for _, tier := range rootTiers {
		t.Run(tier, func(t *testing.T) {
			needRootTier(t, tier)
			nestedHooksRefused(t, rootSceneFor(t, tier))
		})
	}
}
