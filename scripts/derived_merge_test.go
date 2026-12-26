// SPDX-License-Identifier: AGPL-3.0-only

package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// publicDerivedTables are files scripts/regen.sh rewrites that hold one sorted line per entry. Two branches that each
// add an entry between the same two neighbours must merge as text: the tables are marked merge=union, and regen.sh
// then makes them exact. The private tables are in derived_merge_private_test.go.
var publicDerivedTables = []string{
	"internal/cli/testdata/adopt-admission-calls.tsv",
	"tools/rulecheck/baseline_readers.txt",
}

// mergeRepo is a scratch repository holding one table at its place with the attribute files this tree has for it
// (the root's and those of its directories), committed as the base of the branches.
type mergeRepo struct {
	t    *testing.T
	dir  string
	path string
}

func (r mergeRepo) git(args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", "-C", r.dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (r mergeRepo) mustGit(args ...string) {
	r.t.Helper()
	if out, err := r.git(args...); err != nil {
		r.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func newMergeRepo(t *testing.T, root, table string, withAttributes bool) mergeRepo {
	t.Helper()
	r := mergeRepo{t: t, dir: t.TempDir(), path: table}
	r.mustGit("init", "-q", "-b", "base")
	copyFile := func(rel string) {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(r.dir, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	copyFile(table)
	if withAttributes {
		for dir := filepath.Dir(table); ; dir = filepath.Dir(dir) {
			if _, err := os.Stat(filepath.Join(root, dir, ".gitattributes")); err == nil {
				copyFile(filepath.Join(dir, ".gitattributes"))
			}
			if dir == "." {
				break
			}
		}
	}
	r.mustGit("add", "-A")
	r.mustGit("commit", "-q", "-m", "base")
	return r
}

// branch makes a branch from base whose table has line added after the first line, and commits it.
func (r mergeRepo) branch(name, line string) {
	r.t.Helper()
	r.mustGit("checkout", "-q", "-b", name, "base")
	file := filepath.Join(r.dir, r.path)
	data, err := os.ReadFile(file)
	if err != nil {
		r.t.Fatal(err)
	}
	lines := strings.SplitAfter(string(data), "\n")
	edited := append(append(append([]string{}, lines[:1]...), line+"\n"), lines[1:]...)
	if err := os.WriteFile(file, []byte(strings.Join(edited, "")), 0o644); err != nil {
		r.t.Fatal(err)
	}
	r.mustGit("commit", "-q", "-a", "-m", name)
}

func TestDerivedTablesMergeWhenTwoBranchesAddAnEntry(t *testing.T) {
	requireTablesMerge(t, publicDerivedTables)
}

// requireTablesMerge: for each table, two branches that each insert a line at the same place merge without a
// conflict (and without the attribute files they would not, which the test requires so that it cannot pass by accident).
func requireTablesMerge(t *testing.T, tables []string) {
	t.Helper()
	root := filepath.Join("..")
	for _, table := range tables {
		t.Run(table, func(t *testing.T) {
			merge := func(withAttributes bool) (out, merged string, err error) {
				r := newMergeRepo(t, root, table, withAttributes)
				r.branch("a", "entry-from-branch-a")
				r.branch("b", "entry-from-branch-b")
				out, err = r.git("merge", "--no-edit", "a")
				data, readErr := os.ReadFile(filepath.Join(r.dir, table))
				if readErr != nil {
					t.Fatal(readErr)
				}
				return out, string(data), err
			}
			if out, _, err := merge(false); err == nil {
				t.Fatalf("without the attribute the same two branches merge, so this test shows nothing:\n%s", out)
			}
			out, merged, err := merge(true)
			if err != nil {
				t.Fatalf("two branches that each add an entry do not merge as text: %v\n%s", err, out)
			}
			for _, want := range []string{"entry-from-branch-a\n", "entry-from-branch-b\n"} {
				if !strings.Contains(merged, want) {
					t.Errorf("the merged table lost %q", strings.TrimSpace(want))
				}
			}
			if strings.Contains(merged, "<<<<<<<") {
				t.Error("the merged table holds conflict markers")
			}
		})
	}
}
