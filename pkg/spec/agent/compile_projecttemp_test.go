// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const projectTempContract = "version: 0\nname: a\ncommand: [python]\nfs:\n  write: [./.tego/tmp/]\n"

// The run's temporary folder is the one write entry whose missing parent compiles: a learned contract compiles in a
// clean clone, where .tego does not exist, and the table marks the entry for the run to make.
func TestProjectTempCompilesWithoutDotTego(t *testing.T) {
	f := newFixture(t)
	rt, ds := f.compile(f.load(projectTempContract))
	r := findFS(rt, FSWrite, filepath.Join(f.project, ".tego", "tmp"))
	if r == nil || r.ProjectTemp != f.project || !r.Missing {
		t.Fatalf("entry %+v, want a missing ProjectTemp write rule; diagnostics %s", r, render(ds))
	}
}

// Any other entry whose parent is missing keeps the error, and so does the same name in another folder.
func TestProjectTempExceptionIsExact(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for _, entry := range []string{"./.tego/other/", "./.tego/tmp/sub/", "./sub/.tego/tmp/", "./.tego/"} {
		c := f.load("version: 0\nname: a\ncommand: [python]\nfs:\n  write: [" + entry + "]\n")
		rt, ds, _ := f.compileErr(c)
		if entry == "./.tego/" {
			if r := findFS(rt, FSWrite, filepath.Join(f.project, ".tego")); r == nil || r.ProjectTemp != "" {
				t.Errorf("%s: %+v marked as the temporary folder", entry, r)
			}
			continue
		}
		if !strings.Contains(render(ds), CodePathMissing) {
			t.Errorf("%s compiled with its parent missing: %s", entry, render(ds))
		}
	}
}

// A .tego or tmp that is a link or a file stops the compile: the run never follows one.
func TestProjectTempRefusesLinksAndFiles(t *testing.T) {
	f := newFixture(t)
	elsewhere := filepath.Join(f.root, "elsewhere")
	if err := os.MkdirAll(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	tego := filepath.Join(f.project, ".tego")
	cases := map[string]func(){
		".tego a link":     func() { mustSymlink(t, elsewhere, tego) },
		".tego a file":     func() { f.file(tego, "x", 0o644) },
		".tego/tmp a link": func() { mustMkdir(t, tego); mustSymlink(t, elsewhere, filepath.Join(tego, "tmp")) },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			g := newFixture(t)
			tego = filepath.Join(g.project, ".tego")
			setup()
			_, ds, _ := g.compileErr(g.load(projectTempContract))
			if !HasErrors(ds) || !strings.Contains(render(ds), "never through a link") {
				t.Fatalf("compiled: %s", render(ds))
			}
		})
	}
}

func mustMkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
}
