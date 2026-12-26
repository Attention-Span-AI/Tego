// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// controlFiles are the cgroup files that say which processes a cgroup holds and whether they are frozen.
var controlFiles = []string{"cgroup.procs", "cgroup.events", "cgroup.freeze", "cgroup.stat", "cgroup.threads"}

// TestRunCgroupReadersAreClassified holds the inventory of the code that names a run's cgroup control files
// (testdata/run_cgroup_readers.txt): a launched run's scope holds no process, so a reader added later that lists the
// agent's processes from the scope reads an empty cgroup and would not be noticed, and one written for a flat scope is
// classified here when it is made, not found later by a review (ADR 0161).
func TestRunCgroupReadersAreClassified(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, top := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, name := range controlFiles {
				if strings.Contains(string(b), name) {
					rel, _ := filepath.Rel(root, p)
					found = append(found, filepath.ToSlash(rel))
					break
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(found)
	f, err := os.Open("testdata/run_cgroup_readers.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // read only
	var listed []string
	classes := map[string]bool{"agent-tree": true, "scope": true, "own": true, "other": true}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) != 3 || !classes[cols[1]] {
			t.Fatalf("malformed line %q: want path, class, note", line)
		}
		listed = append(listed, cols[0])
	}
	for _, p := range found {
		if !slices.Contains(listed, p) {
			t.Errorf("%s names a cgroup control file and is not in testdata/run_cgroup_readers.txt: does it list the agent's processes? Then it reads the agent leaf (Cgroup.AgentTree); class it there", p)
		}
	}
	for _, p := range listed {
		if !slices.Contains(found, p) {
			t.Errorf("testdata/run_cgroup_readers.txt lists %s, which names no cgroup control file now", p)
		}
	}
}
