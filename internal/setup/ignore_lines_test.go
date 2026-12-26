// SPDX-License-Identifier: AGPL-3.0-only

package setup

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/beneath"
)

// TestGitSeesNoneOfWhatAnAgentKeeps: with IgnoreFile there, git shows of .tego/ only what a person put into it, for an
// agent set up later too. A file, or a link, of the person's at the name stays as it is.
func TestGitSeesNoneOfWhatAnAgentKeeps(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "safe.directory=*"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	git("init", "-q")
	res, err := Compose(Options{Presets: []string{"repo-only-writes"}, Agent: "claude-code", Name: "shop", Dir: dir, Writes: []string{dir + "/"}})
	if err != nil {
		t.Fatal(err)
	}
	root, err := beneath.Root(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if _, err := CreateAt(t.Context(), root, res, dir); err != nil {
		t.Fatal(err)
	}
	if err := IgnoreAt(t.Context(), root, dir, res.Ignore); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"claude/projects/s.jsonl", "cache/npm/x", "tmp/x", "pi/auth.json", "agents/claude/shop.yaml"} {
		p := filepath.Join(dir, ".tego", f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := git("status", "--porcelain", "--untracked-files=all"), "?? .tego/agents/claude/shop.yaml\n"; got != want {
		t.Errorf("git sees %q, want %q", got, want)
	}

	path, theirs := filepath.Join(dir, IgnoreFile), filepath.Join(dir, "theirs")
	for name, put := range map[string]func() error{
		"a file": func() error { return os.WriteFile(path, []byte("mine\n"), 0o600) },
		"a link": func() error { return os.Symlink(theirs, path) },
	} {
		if err := errors.Join(os.Remove(path), put()); err != nil {
			t.Fatal(err)
		}
		if err := IgnoreAt(t.Context(), root, dir, res.Ignore); err != nil {
			t.Errorf("%s at the name: %v", name, err)
		}
		if b, err := os.ReadFile(path); (err == nil && string(b) != "mine\n") || exists(theirs) {
			t.Errorf("%s at the name was written to: %q", name, b)
		}
	}
}

// Every folder the contract makes under .tego/ is covered by a .gitignore line, and the lines are each named once with
// none that another line already covers: what a page tells a person to add and what init adds are the same short list.
func TestEveryGeneratedStateFolderIsIgnoredOnce(t *testing.T) {
	cases := map[string]struct {
		o     Options
		files []string
	}{
		"folders a person adds and the temp folder": {Options{Presets: []string{"repo-only-writes"}, Writes: []string{"src/", "notes/"}, Command: "true", Name: "a"}, nil},
		"an agent's own folder":                     {Options{Presets: []string{"repo-only-writes"}, Writes: []string{"src/"}, Agent: "claude-code", Name: "a"}, nil},
		"a read-only project, the agent's own":      {Options{Presets: []string{"no-secrets"}, Agent: "claude-code", Name: "a", ReadOnlyProject: true}, nil},
		"a read-only project, a custom command":     {Options{Presets: []string{"no-secrets"}, Command: "true", Name: "a", ReadOnlyProject: true}, nil},
		"a Go project":                              {Options{Presets: []string{"repo-only-writes"}, Writes: []string{"src/"}, Command: "true", Name: "a"}, []string{"go.mod", "package.json"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
				t.Fatal(err)
			}
			for _, f := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, f), []byte("{}"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			tc.o.Dir = dir
			r, err := Compose(tc.o)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range r.MakeDirs {
				rel, err := filepath.Rel(dir, d)
				if err != nil || !strings.HasPrefix(rel, ".tego"+string(filepath.Separator)) {
					continue // a folder the person added is theirs to keep or ignore
				}
				rel = filepath.ToSlash(rel) + "/"
				if !slices.ContainsFunc(r.Ignore, func(l string) bool { return strings.HasPrefix(rel, l) }) {
					t.Errorf("%s is made and no .gitignore line covers it: %q", rel, r.Ignore)
				}
			}
			for i, l := range r.Ignore {
				for j, o := range r.Ignore {
					if i != j && strings.HasPrefix(l, o) {
						t.Errorf("%q is named beside %q, which already covers it (or twice): %q", l, o, r.Ignore)
					}
				}
			}
		})
	}
}
