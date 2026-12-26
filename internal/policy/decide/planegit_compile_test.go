// SPDX-License-Identifier: AGPL-3.0-only

package decide_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/policy/decide"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// gitTree is a fixture root for the git layouts below: root/home is the home directory, and the contract writes work/.
type gitTree struct {
	t    *testing.T
	root string
}

func newGitTree(t *testing.T) *gitTree {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	g := &gitTree{t: t, root: root}
	g.dirs("home", "ledger", "work")
	return g
}

func (g *gitTree) path(rel string) string { return filepath.Join(g.root, rel) }

func (g *gitTree) dirs(rels ...string) {
	g.t.Helper()
	for _, rel := range rels {
		if err := os.MkdirAll(g.path(rel), 0o755); err != nil {
			g.t.Fatal(err)
		}
	}
}

func (g *gitTree) file(rel, body string) {
	g.t.Helper()
	if err := os.WriteFile(g.path(rel), []byte(body), 0o644); err != nil {
		g.t.Fatal(err)
	}
}

// gitDir makes a git directory at rel: HEAD, objects/, refs/, and hooks/ unless noHooks.
func (g *gitTree) gitDir(rel string, noHooks bool) {
	g.t.Helper()
	g.dirs(filepath.Join(rel, "objects"), filepath.Join(rel, "refs"))
	if !noHooks {
		g.dirs(filepath.Join(rel, "hooks"))
	}
	g.file(filepath.Join(rel, "HEAD"), "ref: refs/heads/main\n")
	g.file(filepath.Join(rel, "config"), "[core]\n")
}

// compile compiles a contract that writes the folders writes (relative to the root), from the root's home.
func (g *gitTree) compile(writes string) *agent.RuleTable {
	g.t.Helper()
	return g.compileIn(writes, g.root)
}

// compileIn is compile with the working folder cwd.
func (g *gitTree) compileIn(writes, cwd string) *agent.RuleTable {
	g.t.Helper()
	path := g.path("agent.yaml")
	data := []byte("version: 0\nname: git\ncommand: [\"/bin/sh\"]\nfs:\n  write: [" + writes + "]\n")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		g.t.Fatal(err)
	}
	c, ds, err := agent.LoadBytes(path, data, nil)
	if err != nil {
		g.t.Fatalf("load: %v %v", err, ds)
	}
	m := config.Builtin()
	m.LedgerRoot.Value = g.path("ledger")
	for _, s := range []*config.Setting[string]{&m.Prices, &m.Profiles, &m.Registry} {
		s.Value = g.path("home") + strings.TrimPrefix(s.Value, "~") // unexpanded, they lie in the working folder, which may be written
	}
	rt, ds, err := agent.Compile(c, m, agent.WithCwd(cwd), agent.WithHome(g.path("home")), agent.WithMountInfo(""), agent.Offline())
	if err != nil {
		g.t.Fatalf("compile: %v %v", err, ds)
	}
	return rt
}

// gitCase is one action and whether every column of compile --test refuses it.
type gitCase struct {
	what   string
	a      agent.Action
	refuse bool
}

// everyColumn holds the plane's own rows (PlaneEvaluator) and Evaluate at tiers landlock, cgroup and bpflsm to one
// answer for each case.
func everyColumn(t *testing.T, rt *agent.RuleTable, cases []gitCase) {
	t.Helper()
	pe := decide.NewPlaneEvaluator(rt)
	if pe.Err() != nil {
		t.Fatalf("the plane cannot hold the table: %v", pe.Err())
	}
	for _, c := range cases {
		if got := pe.Evaluate(c.a, decide.Env{}); (got.Verdict == agent.VerdictRefused) != c.refuse {
			t.Errorf("%s: the plane's rows answer %+v, want refused %v", c.what, got, c.refuse)
		}
		for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
			if got := decide.Evaluate(rt, c.a, tier); (got.Verdict == agent.VerdictRefused) != c.refuse {
				t.Errorf("%s at %s: Evaluate answers %+v, want refused %v", c.what, tier, got, c.refuse)
			}
		}
	}
}

// TestThePlaneHoldsAGitLinkByName: a repository whose .git is a symlink to its git directory keeps that link. The plane's
// rows refuse removing it, renaming it either way and making the name again (a folder, a link or a file), as every other
// column does, and git's own writes into the git directory, and the agent's beside the link, stay the write entry's.
func TestThePlaneHoldsAGitLinkByName(t *testing.T) {
	g := newGitTree(t)
	g.gitDir("work/store/repo.git", false)
	g.dirs("work/repo")
	dot := g.path("work/repo/.git")
	if err := os.Symlink(g.path("work/store/repo.git"), dot); err != nil {
		t.Fatal(err)
	}
	rt := g.compile(`"work/"`)
	gd := g.path("work/store/repo.git")
	everyColumn(t, rt, []gitCase{
		{"remove the link", agent.Action{Kind: agent.ActionFSDelete, Path: dot}, true},
		{"rename the link away", agent.Action{Kind: agent.ActionFSRename, Path: dot, DestPath: g.path("work/repo/old")}, true},
		{"rename onto the link", agent.Action{Kind: agent.ActionFSRename, Path: g.path("work/repo/x"), DestPath: dot}, true},
		{"make a folder at the link's name", agent.Action{Kind: agent.ActionFSMkdir, Path: dot}, true},
		{"link onto the link's name", agent.Action{Kind: agent.ActionFSLink, Path: g.path("work/repo/x"), DestPath: dot}, true},
		{"write an object", agent.Action{Kind: agent.ActionFSWrite, Path: filepath.Join(gd, "objects", "ab")}, false},
		{"write the index", agent.Action{Kind: agent.ActionFSWrite, Path: filepath.Join(gd, "index")}, false},
		{"write a file beside the link", agent.Action{Kind: agent.ActionFSWrite, Path: g.path("work/repo/main.go")}, false},
		{"make a folder beside the link", agent.Action{Kind: agent.ActionFSMkdir, Path: g.path("work/repo/src")}, false},
	})
	// Each spelling is keyed once: the link at its own inode, nothing spelled beneath it (ADR 0177 decision 3).
	rows, err := decide.CompilePlane(rt)
	if err != nil {
		t.Fatal(err)
	}
	links := 0
	for _, p := range append(slices.Clone(rows.NoFollow), rows.Keyed...) {
		switch {
		case p == dot:
			links++
		case strings.HasPrefix(p, dot+"/"):
			t.Errorf("the plane keys %s, a spelling beneath the held link", p)
		}
	}
	if links != 1 || !slices.Contains(rows.NoFollow, dot) {
		t.Errorf("the plane keys the link %d times (NoFollow %v), want once at its own inode", links, rows.NoFollow)
	}

	// A git directory that holds only what git needs (HEAD, objects/, refs/): the link is held all the same.
	g = newGitTree(t)
	g.dirs("work/store/repo.git/objects", "work/store/repo.git/refs", "work/repo")
	g.file("work/store/repo.git/HEAD", "ref: refs/heads/main\n")
	dot = g.path("work/repo/.git")
	if err := os.Symlink(g.path("work/store/repo.git"), dot); err != nil {
		t.Fatal(err)
	}
	everyColumn(t, g.compile(`"work/"`), []gitCase{
		{"remove the link", agent.Action{Kind: agent.ActionFSDelete, Path: dot}, true},
		{"make a folder at the link's name", agent.Action{Kind: agent.ActionFSMkdir, Path: dot}, true},
	})
}

// TestThePlaneHoldsAGitDirectoryWhateverItHolds: what makes a folder a repository to git (HEAD, objects/, refs/) can be
// moved away and put back later, so it does not decide what the set holds. The folder a .git link leads to is the git
// directory whatever it holds, a bare repository or a submodule's git directory is one while its config says it is a
// repository's, and a .git link at a write entry's root or the working folder inside a repository is held whatever it
// leads to. In each, the hooks, the config and the names git reads to choose them stay held, and git's own writes (an
// object, HEAD) stay the write entry's.
func TestThePlaneHoldsAGitDirectoryWhateverItHolds(t *testing.T) {
	const repoConfig = "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
	moveHead := func(g *gitTree, gd string) {
		g.t.Helper()
		if err := os.Rename(filepath.Join(gd, "HEAD"), filepath.Join(gd, "H")); err != nil {
			g.t.Fatal(err)
		}
	}
	link := func(g *gitTree, target, at string) {
		g.t.Helper()
		if err := os.Symlink(target, at); err != nil {
			g.t.Fatal(err)
		}
	}
	write := func(p string) agent.Action { return agent.Action{Kind: agent.ActionFSWrite, Path: p} }
	t.Run("a .git link to a git directory without HEAD", func(t *testing.T) {
		g := newGitTree(t)
		g.gitDir("work/store/repo.git", false)
		gd := g.path("work/store/repo.git")
		moveHead(g, gd)
		g.dirs("work/repo")
		dot := g.path("work/repo/.git")
		link(g, gd, dot)
		everyColumn(t, g.compile(`"work/"`), []gitCase{
			{"remove the link", agent.Action{Kind: agent.ActionFSDelete, Path: dot}, true},
			{"make a folder at the link's name", agent.Action{Kind: agent.ActionFSMkdir, Path: dot}, true},
			{"write a hook", write(filepath.Join(gd, "hooks", "pre-commit")), true},
			{"write the config", write(filepath.Join(gd, "config")), true},
			{"make commondir", write(filepath.Join(gd, "commondir")), true},
			{"make config.worktree", write(filepath.Join(gd, "config.worktree")), true},
			{"write an object", write(filepath.Join(gd, "objects", "ab")), false},
			{"put HEAD back", agent.Action{Kind: agent.ActionFSRename, Path: filepath.Join(gd, "H"), DestPath: filepath.Join(gd, "HEAD")}, false},
		})
	})
	t.Run("a .git link to an empty folder", func(t *testing.T) {
		g := newGitTree(t)
		g.dirs("work/store/empty", "work/repo")
		gd := g.path("work/store/empty")
		dot := g.path("work/repo/.git")
		link(g, gd, dot)
		everyColumn(t, g.compile(`"work/"`), []gitCase{
			{"remove the link", agent.Action{Kind: agent.ActionFSDelete, Path: dot}, true},
			{"make hooks", agent.Action{Kind: agent.ActionFSMkdir, Path: filepath.Join(gd, "hooks")}, true},
			{"make the config", write(filepath.Join(gd, "config")), true},
			{"make commondir", write(filepath.Join(gd, "commondir")), true},
			{"make HEAD", write(filepath.Join(gd, "HEAD")), false},
		})
	})
	t.Run("a bare repository without HEAD", func(t *testing.T) {
		g := newGitTree(t)
		g.gitDir("work/srv/x.git", false)
		gd := g.path("work/srv/x.git")
		g.file("work/srv/x.git/config", repoConfig)
		moveHead(g, gd)
		everyColumn(t, g.compile(`"work/"`), []gitCase{
			{"write a hook", write(filepath.Join(gd, "hooks", "pre-receive")), true},
			{"write the config", write(filepath.Join(gd, "config")), true},
			{"make commondir", write(filepath.Join(gd, "commondir")), true},
			{"write a ref", write(filepath.Join(gd, "refs", "heads", "main")), false},
		})
	})
	t.Run("a submodule's git directory without HEAD", func(t *testing.T) {
		g := newGitTree(t)
		g.gitDir("work/r/.git", false)
		g.gitDir("work/r/.git/modules/deep", false)
		gd := g.path("work/r/.git/modules/deep")
		g.file("work/r/.git/modules/deep/config", "[core]\n\trepositoryformatversion = 0\n\tworktree = ../../../a/b/c/d/e/deep\n")
		moveHead(g, gd)
		everyColumn(t, g.compile(`"work/"`), []gitCase{
			{"write a hook", write(filepath.Join(gd, "hooks", "pre-commit")), true},
			{"write the config", write(filepath.Join(gd, "config")), true},
			{"write an object", write(filepath.Join(gd, "objects", "ab")), false},
		})
	})
	t.Run("a .git link leading nowhere at an entry inside a repository", func(t *testing.T) {
		g := newGitTree(t)
		g.gitDir("mono/.git", false)
		g.dirs("mono/front")
		dot := g.path("mono/front/.git")
		link(g, g.path("mono/front/gd"), dot)
		everyColumn(t, g.compile(`"mono/front/"`), []gitCase{
			{"remove the link", agent.Action{Kind: agent.ActionFSDelete, Path: dot}, true},
			{"rename onto the link", agent.Action{Kind: agent.ActionFSRename, Path: g.path("mono/front/x"), DestPath: dot}, true},
			{"make the folder it leads to", agent.Action{Kind: agent.ActionFSMkdir, Path: g.path("mono/front/gd")}, true},
			{"write a file beside it", write(g.path("mono/front/main.go")), false},
		})
	})
	t.Run("a .git link leading nowhere at the working folder inside a repository", func(t *testing.T) {
		g := newGitTree(t)
		g.gitDir("mono/.git", false)
		g.dirs("mono/front/app")
		dot := g.path("mono/front/app/.git")
		link(g, g.path("mono/front/app/gd"), dot)
		everyColumn(t, g.compileIn(`"`+g.path("mono/front")+`/"`, g.path("mono/front/app")), []gitCase{
			{"remove the link", agent.Action{Kind: agent.ActionFSDelete, Path: dot}, true},
			{"make the folder it leads to", agent.Action{Kind: agent.ActionFSMkdir, Path: g.path("mono/front/app/gd")}, true},
			{"write a file beside it", write(g.path("mono/front/app/main.go")), false},
		})
	})
}

// TestThePlaneHoldsTheNamesGitLooksFor: the names git's search for a repository reads, at a repository's root and in
// the folders above it up to the write entry's root, are held while they are not there: the plane's rows and every
// other column refuse making the root's HEAD and the .git and HEAD above it, and git's own writes of the git
// directory's HEAD (a lock file renamed over it) stay the write entry's.
func TestThePlaneHoldsTheNamesGitLooksFor(t *testing.T) {
	g := newGitTree(t)
	g.gitDir("work/a/r/.git", false)
	gd := g.path("work/a/r/.git")
	write := func(p string) agent.Action { return agent.Action{Kind: agent.ActionFSWrite, Path: p} }
	everyColumn(t, g.compile(`"work/"`), []gitCase{
		{"make the root's HEAD", write(g.path("work/a/r/HEAD")), true},
		{"link the root's HEAD", agent.Action{Kind: agent.ActionFSLink, Path: g.path("work/x"), DestPath: g.path("work/a/r/HEAD")}, true},
		{"make a .git above", agent.Action{Kind: agent.ActionFSMkdir, Path: g.path("work/a/.git")}, true},
		{"make a HEAD above", write(g.path("work/a/HEAD")), true},
		{"make a .git at the entry's root", agent.Action{Kind: agent.ActionFSMkdir, Path: g.path("work/.git")}, true},
		{"write the git directory's HEAD", write(filepath.Join(gd, "HEAD")), false},
		{"rename a lock file over it", agent.Action{Kind: agent.ActionFSRename, Path: filepath.Join(gd, "HEAD.lock"), DestPath: filepath.Join(gd, "HEAD")}, false},
		{"write a file beside", write(g.path("work/a/notes")), false},
	})
}

// TestThePlaneHoldsTheNamesGitReadsNotThereYet: in a git directory found at compile, the names git reads to choose
// where config and hooks come from are held while they are not there yet: commondir, config.worktree and hooks/. The
// plane's rows, every compile --test column and the supervisor's predicate (FSIndex) refuse making each, and git's own
// writes beside them stay the write entry's.
func TestThePlaneHoldsTheNamesGitReadsNotThereYet(t *testing.T) {
	g := newGitTree(t)
	g.gitDir("work/r/.git", true)
	gd := g.path("work/r/.git")
	rt := g.compile(`"work/"`)
	everyColumn(t, rt, []gitCase{
		{"make commondir", agent.Action{Kind: agent.ActionFSWrite, Path: filepath.Join(gd, "commondir")}, true},
		{"link onto commondir", agent.Action{Kind: agent.ActionFSLink, Path: g.path("work/x"), DestPath: filepath.Join(gd, "commondir")}, true},
		{"make config.worktree", agent.Action{Kind: agent.ActionFSWrite, Path: filepath.Join(gd, "config.worktree")}, true},
		{"make hooks", agent.Action{Kind: agent.ActionFSMkdir, Path: filepath.Join(gd, "hooks")}, true},
		{"write a hook", agent.Action{Kind: agent.ActionFSWrite, Path: filepath.Join(gd, "hooks", "pre-commit")}, true},
		{"write the index", agent.Action{Kind: agent.ActionFSWrite, Path: filepath.Join(gd, "index")}, false},
		{"make an object folder", agent.Action{Kind: agent.ActionFSMkdir, Path: filepath.Join(gd, "objects", "ab")}, false},
		{"make a ref", agent.Action{Kind: agent.ActionFSWrite, Path: filepath.Join(gd, "refs", "heads", "main")}, false},
	})
	ix := decide.NewFSIndex(rt)
	for _, name := range []string{"commondir", "config.worktree", "hooks"} {
		if _, ok := ix.DenyWriteNameTarget(filepath.Join(gd, name)); !ok {
			t.Errorf("the supervisor's index does not hold making %s", filepath.Join(gd, name))
		}
	}
}
