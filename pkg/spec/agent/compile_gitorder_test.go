// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const gitOrderHead = "version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [%s]\n"

// gitDirOf lays out a git directory at gd whose config is config: HEAD, objects/, refs/ and hooks/.
func gitDirOf(t *testing.T, f *fixture, gd, config string) {
	t.Helper()
	for _, d := range []string{"objects", "refs", "hooks"} {
		if err := os.MkdirAll(filepath.Join(gd, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.file(filepath.Join(gd, "HEAD"), "ref: refs/heads/main\n", 0o644)
	f.file(filepath.Join(gd, "config"), config, 0o644)
}

// gitNamesHeld fails t unless the git directory gd's commondir and config.worktree, not there, are held names.
func gitNamesHeld(t *testing.T, rt *RuleTable, gd string, ds []Diagnostic) {
	t.Helper()
	for _, n := range []string{"commondir", "config.worktree"} {
		if !holdsName(rt, filepath.Join(gd, n)) {
			t.Errorf("%s is no held name\n%s", filepath.Join(gd, n), render(ds))
		}
	}
}

// TestGitsOwnNamesComeFirst: what a repository's configs name cannot spend the names git reads there whatever they say.
// A config at a repository's root, which git reads only when the root is a git directory itself, makes it none while it
// has a .git, so eight core.hooksPath values there spend nothing; a repository as the write entry whose root config
// includes seventy files the same; and a repository the walk finds whose own config includes eight files not there
// keeps its commondir and config.worktree held, since those are probed first.
func TestGitsOwnNamesComeFirst(t *testing.T) {
	t.Parallel()
	var hooks, includes strings.Builder
	hooks.WriteString("[core]\n\trepositoryformatversion = 0\n")
	for i := range maxHooksValues {
		fmt.Fprintf(&hooks, "\thooksPath = h%d\n", i)
	}
	includes.WriteString("[core]\n\trepositoryformatversion = 0\n")
	for i := range 70 {
		fmt.Fprintf(&includes, "[include]\n\tpath = inc%d\n", i)
	}
	t.Run("a root config in a repository the walk finds", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		r := filepath.Join(work, "r")
		gitRepo(t, f, r)
		f.file(filepath.Join(r, "config"), hooks.String(), 0o644)
		rt, ds := f.compile(f.load(fmt.Sprintf(gitOrderHead, strconv.Quote(work))))
		gitNamesHeld(t, rt, filepath.Join(r, ".git"), ds)
		if holdsName(rt, filepath.Join(r, "h0")) || holdsName(rt, filepath.Join(r, "hooks")) {
			t.Errorf("the root, which has a .git, was taken for a git directory:\n%s", render(ds))
		}
	})
	t.Run("a root config in the repository that is the write entry", func(t *testing.T) {
		f := newFixture(t)
		r := filepath.Join(f.project, "r")
		gitRepo(t, f, r)
		f.file(filepath.Join(r, "config"), includes.String(), 0o644)
		rt, ds := f.compile(f.load(fmt.Sprintf(gitOrderHead, strconv.Quote(r))))
		gitNamesHeld(t, rt, filepath.Join(r, ".git"), ds)
	})
	t.Run("a repository's own config that includes files not there", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		r := filepath.Join(work, "r")
		var own strings.Builder
		own.WriteString("[core]\n")
		for i := range maxHeldRepo {
			fmt.Fprintf(&own, "[include]\n\tpath = ../inc%d\n", i)
		}
		gitDirOf(t, f, filepath.Join(r, ".git"), own.String())
		rt, ds := f.compile(f.load(fmt.Sprintf(gitOrderHead, strconv.Quote(work))))
		gitNamesHeld(t, rt, filepath.Join(r, ".git"), ds)
	})
}

// TestOneConfigSpendsAtMostItsShare: a git config's include and core.hooksPath values spend at most maxHeldConfig of
// their repository's names. A repository listed first whose config names seventy files and eight hooks folders not
// there cannot spend the share of the repositories after it, the warning names the config whose values it left out,
// and under fs.assurance: kernel that is an error.
func TestOneConfigSpendsAtMostItsShare(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	a, b := filepath.Join(f.project, "a"), filepath.Join(f.project, "b")
	var many strings.Builder
	many.WriteString("[core]\n")
	for i := range maxHooksValues {
		fmt.Fprintf(&many, "\thooksPath = h%d\n", i)
	}
	for i := range 70 {
		fmt.Fprintf(&many, "[include]\n\tpath = ../inc%d\n", i)
	}
	gitDirOf(t, f, filepath.Join(a, ".git"), many.String())
	gitRepo(t, f, b)
	contract := fmt.Sprintf(gitOrderHead, strconv.Quote(a)+", "+strconv.Quote(b))
	rt, ds := f.compile(f.load(contract))
	gitNamesHeld(t, rt, filepath.Join(a, ".git"), ds)
	gitNamesHeld(t, rt, filepath.Join(b, ".git"), ds)
	if !holdsName(rt, filepath.Join(b, "HEAD")) {
		t.Errorf("%s is no held name\n%s", filepath.Join(b, "HEAD"), render(ds))
	}
	n := 0
	for i := range 70 {
		if holdsName(rt, filepath.Join(a, fmt.Sprintf("inc%d", i))) {
			n++
		}
	}
	for i := range maxHooksValues {
		if holdsName(rt, filepath.Join(a, fmt.Sprintf("h%d", i))) {
			n++
		}
	}
	if n != maxHeldConfig {
		t.Errorf("the config's values hold %d names, want its share, %d", n, maxHeldConfig)
	}
	config := strconv.Quote(filepath.Join(a, ".git", "config"))
	if !slices.ContainsFunc(overWarnings(ds), func(d Diagnostic) bool { return strings.Contains(d.Message, config) }) {
		t.Errorf("no warning names %s, whose values were left out:\n%s", config, render(ds))
	}
	_, ds, _ = f.compileErr(f.load(contract + "  assurance: kernel\n"))
	if !slices.ContainsFunc(overWarnings(ds), func(d Diagnostic) bool { return strings.Contains(d.Message, config) && d.Severity == SeverityError }) {
		t.Errorf("under fs.assurance: kernel the values left out are no error:\n%s", render(ds))
	}
}

// TestThePersonsRepositoriesComeFirst: the repository the working folder lies in is taken up first, and the walks'
// shares go to the repositories nearest the working folder before those farther away, and among those as near, to the
// ones made first, whatever their names. Ten repositories named to sort first, enough to spend the share of harness and
// editor places, push out neither the person's repository nor the one beside it: farther from the working folder, or
// beside the person's but made after them. The warning names the places it did not hold.
func TestThePersonsRepositoriesComeFirst(t *testing.T) {
	for _, tc := range []struct{ name, planted string }{{"farther", ""}, {"beside", "me"}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			work := filepath.Join(f.project, "work")
			app, lib := filepath.Join(work, "me", "app"), filepath.Join(work, "me", "lib")
			for _, r := range []string{app, lib} {
				gitRepo(t, f, r)
			}
			var planted []string
			for i := range 10 {
				r := filepath.Join(work, tc.planted, fmt.Sprintf("aaa%d", i))
				gitRepo(t, f, r)
				planted = append(planted, r)
			}
			bornLater(t, planted)
			cwd := filepath.Join(app, "src")
			if err := os.MkdirAll(cwd, 0o755); err != nil {
				t.Fatal(err)
			}
			rt, ds := f.compile(f.load(fmt.Sprintf(gitOrderHead, strconv.Quote(work))), WithCwd(cwd))
			for _, r := range []string{app, lib} {
				for _, n := range []string{".claude", ".mcp.json", ".cursor", ".codex", ".gemini", ".vscode", "HEAD"} {
					if !holdsName(rt, filepath.Join(r, n)) {
						t.Errorf("%s is no held name\n%s", filepath.Join(r, n), render(ds))
					}
				}
				gitNamesHeld(t, rt, filepath.Join(r, ".git"), ds)
			}
			over := overWarnings(ds)
			for _, d := range over {
				if strings.Contains(d.Message, strconv.Quote(app)) || strings.Contains(d.Message, strconv.Quote(lib)) {
					t.Errorf("the warning names the person's repositories: %s", d.Message)
				}
			}
			if !slices.ContainsFunc(over, func(d Diagnostic) bool { return strings.Contains(d.Message, strconv.Quote(planted[9])) }) {
				t.Errorf("no warning names %s, whose places the share did not hold:\n%s", planted[9], render(ds))
			}
		})
	}
}

// bornLater makes the folders in later show birth times an hour and more after every other folder's, one second apart
// in their order, for the rest of the test (statBirth), as folders an agent made after the person's would: the file
// system stamps a birth time by its clock's tick, so folders a test makes one after another often share one.
func bornLater(t *testing.T, later []string) {
	t.Helper()
	statx := statBirth
	t.Cleanup(func() { statBirth = statx })
	statBirth = func(dirfd int, path string, flags, mask int, st *unix.Statx_t) error {
		if err := statx(dirfd, path, flags, mask, st); err != nil {
			return err
		}
		st.Mask |= unix.STATX_BTIME
		st.Btime = unix.StatxTimestamp{Sec: 1_700_000_000}
		if i := slices.Index(later, path); i >= 0 {
			st.Btime.Sec += 3600 + int64(i)
		}
		return nil
	}
}

// TestTheWarningNamesTwentyPlaces: the warning for places not held names the first twenty repositories and folders
// they lie in and counts the rest.
func TestTheWarningNamesTwentyPlaces(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	work := filepath.Join(f.project, "work")
	for i := range 40 {
		gitRepo(t, f, filepath.Join(work, fmt.Sprintf("c%02d", i)))
	}
	_, ds := f.compile(f.load(fmt.Sprintf(gitOrderHead, strconv.Quote(work))))
	over := overWarnings(ds)
	if len(over) != 1 {
		t.Fatalf("%d warnings for places not held, want one:\n%s", len(over), render(ds))
	}
	named := regexp.MustCompile(`"`+regexp.QuoteMeta(filepath.Join(work, "c"))+`\d\d"`).FindAllString(over[0].Message, -1)
	more := regexp.MustCompile(` and (\d+) more`).FindStringSubmatch(over[0].Message)
	if len(named) != maxPlacesNamed || more == nil {
		t.Fatalf("the warning names %d places and counts %v of the rest, want %d and a count:\n%s", len(named), more,
			maxPlacesNamed, over[0].Message)
	}
	if rest, _ := strconv.Atoi(more[1]); rest+len(named) > 40 || rest == 0 {
		t.Errorf("%d named and %d more, of 40 repositories", len(named), rest)
	}
}
