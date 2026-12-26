// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// testSource is one parsed _test.go file of the tree, in every build (a file behind a tag is read like any other:
// the checks below hold what the tests say, not what one build compiles).
type testSource struct {
	Rel     string // slash-separated, relative to the root
	File    *ast.File
	Imports map[string]string // local name -> import path
}

var (
	testSourcesOnce sync.Once
	testSourcesAll  []testSource
	testSourcesErr  error
)

// treeTestSources parses every _test.go file under the repository root once per test binary. It leaves out what no
// rule of the tree's tests governs: the folders the link check skips (linkSkipDirs: version control, working notes,
// the archive, testdata), vendored code and the Rust twin.
func treeTestSources(t *testing.T) []testSource {
	t.Helper()
	testSourcesOnce.Do(func() {
		root := "../.."
		testSourcesErr = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if linkSkipDirs[d.Name()] || d.Name() == "vendor" || d.Name() == "rust" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			imports := map[string]string{}
			for _, imp := range f.Imports {
				p, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					continue
				}
				name := p[strings.LastIndex(p, "/")+1:]
				if imp.Name != nil {
					name = imp.Name.Name
				}
				imports[name] = p
			}
			testSourcesAll = append(testSourcesAll, testSource{filepath.ToSlash(rel), f, imports})
			return nil
		})
	})
	if testSourcesErr != nil {
		t.Fatal(testSourcesErr)
	}
	return testSourcesAll
}
