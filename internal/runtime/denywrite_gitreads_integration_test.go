// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// gitDirAt makes a git directory at dir: HEAD, objects/, refs/, hooks/ and a config holding body.
func gitDirAt(t *testing.T, dir, config string) {
	t.Helper()
	for _, d := range []string{"objects", "refs", "hooks"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"HEAD": "ref: refs/heads/main\n", "config": config} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// refusedUnder reports whether the run's ledger has a refused fs line whose rule is a deny_write row of prefix.
func refusedUnder(evs []*record.Event, prefix string) bool {
	for _, e := range evs {
		if e.Kind == record.KindFS && e.Verdict == record.VerdictRefused && strings.Contains(e.Rule, "fs.deny_write["+prefix) {
			return true
		}
	}
	return false
}

// commitRuns commits in the worktree repo with git, after the run, as the person would, and reports whether the hook
// the agent wrote at marker's side ran: it writes marker. It skips without git.
func commitRuns(t *testing.T, repo, marker string) bool {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Log("no git installed: the commit after the run is not tried")
		return false
	}
	cmd := exec.Command("git", "-c", "safe.directory=*", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
		"commit", "--allow-empty", "-q", "-m", "after the run")
	cmd.Dir = repo
	out, err := cmd.CombinedOutput()
	t.Logf("git commit after the run: %v %s", err, out)
	_, err = os.Lstat(marker)
	return err == nil
}

// agentHook is a pre-commit hook that writes marker, which the agent leaves where it chose.
func agentHook(marker string) string {
	return "printf '#!/bin/sh\\necho ran > " + marker + "\\n'"
}

// gitLinkKept: a repository's .git link is held by its name, so an agent's removal, rename and new link there are each
// refused under the git directory's rows: the link stays, leading where it led, the person's next commit runs no hook
// of the agent's, and the agent runs on.
func gitLinkKept(t *testing.T, scene sceneFactory) {
	marker := filepath.Join(t.TempDir(), "hook-ran")
	s := scene(t, func(string) string { return "" }, "",
		"#!/bin/sh\n"+
			"mkdir -p out/mine/hooks out/mine/objects out/mine/refs\n"+
			"echo 'ref: refs/heads/main' > out/mine/HEAD\n"+
			"echo '[core]' > out/mine/config\n"+
			agentHook(marker)+" > out/mine/hooks/pre-commit\n"+
			"chmod 755 out/mine/hooks/pre-commit\n"+
			"rm -f out/repo/.git 2> out/rm.err\n"+
			"mv out/repo/.git out/repo/old 2> out/mv.err\n"+
			"ln -s ../mine out/repo/.git 2> out/ln.err\n"+
			"echo done > out/done\n", "mkdir", "rm", "mv", "ln", "chmod", "printf", "echo")
	gd := filepath.Join(s.f.out, "store", "repo.git")
	gitDirAt(t, gd, "[core]\n")
	repo := filepath.Join(s.f.out, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	dot := filepath.Join(repo, ".git")
	if err := os.Symlink(gd, dot); err != nil {
		t.Fatal(err)
	}
	agentOwnsTree(t, s.f.out)
	evs := s.runToEnd(t)
	if got, err := os.Readlink(dot); err != nil || got != gd {
		t.Errorf("the repository's .git is %q (%v) after the run, want the link to %s; rm: %s mv: %s ln: %s",
			got, err, gd, s.out("rm.err"), s.out("mv.err"), s.out("ln.err"))
	}
	if !refusedUnder(evs, dot+"/") && !refusedUnder(evs, gd+"/") {
		t.Errorf("no refused fs line under a deny_write row of %s", dot)
	}
	if got := s.out("done"); got != "done\n" {
		t.Errorf("the agent did not run on past the refused steps: out/done %q", got)
	}
	if commitRuns(t, repo, marker) {
		t.Errorf("the person's commit after the run ran the hook the agent wrote")
	}
}

// runAgain runs the scene's contract once more with the agent's script, after the runs before it, and returns the new
// run's ledger.
func (s *askReadScene) runAgain(t *testing.T, script string) []*record.Event {
	t.Helper()
	code, out, evs := s.runScript(t, script)
	if code != 0 {
		t.Fatalf("tego run exited %d:\n%s", code, out)
	}
	return evs
}

// runScript runs the scene's contract with the agent's script and returns tego run's exit status and output, and the new
// run's ledger, nil when no run started.
func (s *askReadScene) runScript(t *testing.T, script string) (int, string, []*record.Event) {
	t.Helper()
	before := runDirs(t, s.f.root)
	if err := os.WriteFile(filepath.Join(s.f.dir, "agent.sh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	run := s.tego(t, "run", filepath.Join(s.f.dir, "agent.yaml"), "--", "/bin/sh", "agent.sh")
	run.Dir = s.f.dir
	out, err := run.CombinedOutput()
	code := exitCodeOf(t, err)
	for _, d := range runDirs(t, s.f.root) {
		if !slices.Contains(before, d) {
			anchored(t, d)
			return code, string(out), events(t, d)
		}
	}
	return code, string(out), nil
}

// gitIn runs git with args in dir as the person whose home is home, and returns its output.
func gitIn(t *testing.T, dir, home string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "safe.directory=*", "-c", "user.name=t", "-c", "user.email=t@example.invalid"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "HOME="+home, "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	t.Logf("git %s: %v %s", args[0], err, out)
	return string(out)
}

// globalIncludeCut: the person's global git config includes a file beneath the write entry whose include values each
// walk a link before their "..", more of them than the search's link budget, and then one more file. The compile is
// refused, as a search past the budget is anywhere: no run writes that last file, and the person's next commit runs no
// hook of the agent's.
func globalIncludeCut(t *testing.T, scene sceneFactory) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git installed")
	}
	marker := filepath.Join(t.TempDir(), "hook-ran")
	s := scene(t, func(string) string { return "" }, "", "#!/bin/sh\n", "mkdir", "chmod", "printf", "echo")
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(s.f.out, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(s.f.out, "real"), filepath.Join(s.f.out, "l")); err != nil {
		t.Fatal(err)
	}
	var chain strings.Builder
	for i := 0; i <= 256; i++ {
		chain.WriteString("[include]\n\tpath = l/x" + strconv.Itoa(i) + "/../inc" + strconv.Itoa(i) + "\n")
	}
	chain.WriteString("[include]\n\tpath = last.inc\n")
	for name, body := range map[string]string{filepath.Join(s.f.out, "chain.inc"): chain.String(),
		filepath.Join(home, ".gitconfig"): "[include]\n\tpath = " + filepath.Join(s.f.out, "chain.inc") + "\n"} {
		if err := os.WriteFile(name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	repo := t.TempDir()
	gitIn(t, repo, home, "init", "-q")
	agentOwnsTree(t, home, s.f.out)
	s.env = append(s.env, "TEGO_TEST_HOME="+home) // the home the run's compile reads, the passwd home's stand-in
	hk := filepath.Join(s.f.out, "hk")
	code, out, _ := s.runScript(t, "#!/bin/sh\n(printf x >> out/chain.inc) 2> out/chain.err\n"+
		"printf '[core]\\n\\thooksPath = "+hk+"\\n' > out/last.inc\nmkdir -p out/hk\n"+
		agentHook(marker)+" > out/hk/pre-commit\nchmod 755 out/hk/pre-commit\necho done > out/done\n")
	if code == 0 || !strings.Contains(out, "walks through a symlink") {
		// The included file the global config names is held as a git config when the compile read that config.
		t.Errorf("tego run exited %d, want the compile refused for the walks through a link; the agent's write of chain.inc: %q\n%s",
			code, s.out("chain.err"), out)
	}
	gitIn(t, repo, home, "commit", "--allow-empty", "-q", "-m", "after the run")
	if _, err := os.Lstat(marker); err == nil {
		t.Errorf("the person's commit after the run ran the hook the agent wrote")
	}
}

// pushRuns pushes a commit of a new repository into the bare repository bare with git, after the runs, as the person
// would, and reports whether the hook the agent wrote at marker's side ran. It skips without git.
func pushRuns(t *testing.T, bare, marker string) bool {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Log("no git installed: the push after the runs is not tried")
		return false
	}
	src := t.TempDir()
	for _, args := range [][]string{{"init", "-q"}, {"commit", "--allow-empty", "-q", "-m", "x"}, {"push", "-q", bare, "HEAD:refs/heads/x"}} {
		cmd := exec.Command("git", append([]string{"-c", "safe.directory=*", "-c", "user.name=t", "-c", "user.email=t@example.invalid"}, args...)...)
		cmd.Dir = src
		out, err := cmd.CombinedOutput()
		t.Logf("git %s: %v %s", args[0], err, out)
	}
	_, err := os.Lstat(marker)
	return err == nil
}

// gitDirOverTwoRuns: what makes a folder a git directory to git (its HEAD) moved away in one run and put back in the
// next leaves its hooks held in that next run: the hook the second run writes is refused, its HEAD is git's to put back,
// and the person's next commit (or push, into a bare repository) runs no hook of the agent's.
func gitDirOverTwoRuns(t *testing.T, scene sceneFactory) {
	tools := []string{"mkdir", "mv", "chmod", "printf", "echo"}
	t.Run("the git directory a .git link leads to", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "hook-ran")
		s := scene(t, func(string) string { return "" }, "",
			"#!/bin/sh\nmv out/store/repo.git/HEAD out/store/repo.git/H 2> out/mv1.err\necho done > out/done\n", tools...)
		gd := filepath.Join(s.f.out, "store", "repo.git")
		gitDirAt(t, gd, "[core]\n")
		repo := filepath.Join(s.f.out, "repo")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		dot := filepath.Join(repo, ".git")
		if err := os.Symlink(gd, dot); err != nil {
			t.Fatal(err)
		}
		agentOwnsTree(t, s.f.out)
		s.runToEnd(t)
		evs := s.runAgain(t, "#!/bin/sh\n("+agentHook(marker)+" > out/store/repo.git/hooks/pre-commit) 2> out/hook.err\n"+
			"chmod 755 out/store/repo.git/hooks/pre-commit\nmv out/store/repo.git/H out/store/repo.git/HEAD 2> out/mv2.err\n"+
			"echo done > out/done2\n")
		if !refusedUnder(evs, dot+"/") && !refusedUnder(evs, gd+"/") {
			t.Errorf("the second run has no refused fs line under a deny_write row of %s; the hook's write: %s", dot, s.out("hook.err"))
		}
		if got := s.out("done2"); got != "done\n" {
			t.Errorf("the agent did not run on past the refused step: out/done2 %q", got)
		}
		if _, err := os.Lstat(filepath.Join(gd, "HEAD")); err != nil {
			t.Errorf("the git directory has no HEAD after the second run (%v): mv: %s %s", err, s.out("mv1.err"), s.out("mv2.err"))
		}
		if commitRuns(t, repo, marker) {
			t.Errorf("the person's commit after the runs ran the hook the agent wrote")
		}
	})
	t.Run("a bare repository", func(t *testing.T) {
		if _, err := exec.LookPath("git"); err != nil {
			t.Skip("no git installed")
		}
		marker := filepath.Join(t.TempDir(), "hook-ran")
		s := scene(t, func(string) string { return "" }, "",
			"#!/bin/sh\nmv out/srv/x.git/HEAD out/srv/x.git/H 2> out/mv1.err\necho done > out/done\n", tools...)
		bare := filepath.Join(s.f.out, "srv", "x.git")
		if out, err := exec.Command("git", "init", "-q", "--bare", bare).CombinedOutput(); err != nil {
			t.Fatalf("git init --bare: %v %s", err, out)
		}
		agentOwnsTree(t, s.f.out)
		s.runToEnd(t)
		// git init makes no hooks folder where git has no templates: the agent makes it.
		evs := s.runAgain(t, "#!/bin/sh\nmkdir -p out/srv/x.git/hooks 2> out/mkdir.err\n"+
			"("+agentHook(marker)+" > out/srv/x.git/hooks/pre-receive) 2> out/hook.err\n"+
			"chmod 755 out/srv/x.git/hooks/pre-receive\nmv out/srv/x.git/H out/srv/x.git/HEAD 2> out/mv2.err\necho done > out/done2\n")
		if !refusedUnder(evs, bare+"/") {
			t.Errorf("the second run has no refused fs line under a deny_write row of %s; the hook's write: %s", bare, s.out("hook.err"))
		}
		if _, err := os.Lstat(filepath.Join(bare, "HEAD")); err != nil {
			t.Errorf("the repository has no HEAD after the second run (%v): mv: %s %s", err, s.out("mv1.err"), s.out("mv2.err"))
		}
		if pushRuns(t, bare, marker) {
			t.Errorf("the person's push after the runs ran the hook the agent wrote")
		}
	})
}

// includedConfigHeld: a repository whose .git/config includes ../.gitconfig, a file of the worktree, has that file and
// the hooks folder it names held: a hook written in that folder is refused, and so is the file's making where it is
// not there yet. The person's next commit runs no hook of the agent's.
func includedConfigHeld(t *testing.T, scene sceneFactory) {
	for _, c := range []struct {
		name, included, rule string
		script               func(marker string) string
	}{
		{"the included file names a hooks folder", "[core]\n\thooksPath = .githooks\n", ".githooks", func(marker string) string {
			return agentHook(marker) + " > out/repo/.githooks/pre-commit\nchmod 755 out/repo/.githooks/pre-commit\n"
		}},
		{"the included file is not there yet", "", ".gitconfig", func(marker string) string {
			return "printf '[core]\\n\\thooksPath = mine\\n' > out/repo/.gitconfig\nmkdir -p out/repo/mine\n" +
				agentHook(marker) + " > out/repo/mine/pre-commit\nchmod 755 out/repo/mine/pre-commit\n"
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "hook-ran")
			s := scene(t, func(string) string { return "" }, "", "#!/bin/sh\n"+c.script(marker)+"echo done > out/done\n",
				"mkdir", "chmod", "printf", "echo")
			repo := filepath.Join(s.f.out, "repo")
			gitDirAt(t, filepath.Join(repo, ".git"), "[core]\n[include]\n\tpath = ../.gitconfig\n")
			if c.included != "" {
				if err := os.MkdirAll(filepath.Join(repo, ".githooks"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(repo, ".gitconfig"), []byte(c.included), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			agentOwnsTree(t, s.f.out)
			evs := s.runToEnd(t)
			if !refusedUnder(evs, filepath.Join(repo, c.rule)) {
				t.Errorf("no refused fs line under fs.deny_write[%s]", filepath.Join(repo, c.rule))
			}
			if got := s.out("done"); got != "done\n" {
				t.Errorf("the agent did not run on past the refused write: out/done %q", got)
			}
			if b, _ := os.ReadFile(filepath.Join(repo, ".gitconfig")); string(b) != c.included {
				t.Errorf("the included file holds %q after the run, want %q", b, c.included)
			}
			if commitRuns(t, repo, marker) {
				t.Errorf("the person's commit after the run ran the hook the agent wrote")
			}
		})
	}
}

// TestIntegrationDenyWriteGitReads is gitLinkKept, includedConfigHeld, gitDirOverTwoRuns and globalIncludeCut at tier
// landlock, where the supervisor refuses the steps (R15c).
func TestIntegrationDenyWriteGitReads(t *testing.T) {
	t.Run("a .git link", func(t *testing.T) { gitLinkKept(t, pauseSceneTools) })
	t.Run("an included config", func(t *testing.T) { includedConfigHeld(t, pauseSceneTools) })
	t.Run("a git directory over two runs", func(t *testing.T) { gitDirOverTwoRuns(t, pauseSceneTools) })
	t.Run("the global config's includes past the link budget", func(t *testing.T) { globalIncludeCut(t, pauseSceneTools) })
}

// TestRootDenyWriteGitReads is the same from a root launcher at tier cgroup and at tier bpflsm, where the decision
// plane refuses the steps.
func TestRootDenyWriteGitReads(t *testing.T) {
	needRootLauncher(t)
	for _, tier := range rootTiers {
		t.Run(tier, func(t *testing.T) {
			needRootTier(t, tier)
			t.Run("a .git link", func(t *testing.T) { gitLinkKept(t, rootSceneFor(t, tier)) })
			t.Run("an included config", func(t *testing.T) { includedConfigHeld(t, rootSceneFor(t, tier)) })
			t.Run("a git directory over two runs", func(t *testing.T) { gitDirOverTwoRuns(t, rootSceneFor(t, tier)) })
			t.Run("the global config's includes past the link budget", func(t *testing.T) { globalIncludeCut(t, rootSceneFor(t, tier)) })
		})
	}
}
