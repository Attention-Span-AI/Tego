// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	pathpkg "path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// namesAllowed are the packages that may still name a run's record file themselves, each with the stage of the
// segmented-record work that must move it onto the one read path (internal/ledger: Stream, RecordFiles, RecordDescription,
// HasRecord, RecordSize) and the entry's removal with it. The test below fails for an entry its package no longer
// needs, so the list shrinks to nothing and cannot go stale; a package that is not here fails for the first name it
// writes.
var namesAllowed = []struct {
	pkg   string // the package's directory, or one file, from the repository root
	owner string // the stage that removes the entry, or why it is permanent
}{
	{"internal/control/cli", "a3 (the dashboard): rules.go lstats the record to tell a run from a folder"},
	{"internal/control/ledgerview", "a3 (the dashboard): the read model opens, stats and exports the record file by path"},
	{"internal/check/receipt", "a4 (the kept receipt): the binding hashes the file, and v4 hashes the joined segments"},
	{"internal/check/cireceipt", "permanent: the CI evidence bundle holds one member, run/events.jsonl, which is the joined record (a4 collects it)"},
	{"pkg/spec/record/chaincheck", "permanent: the pure check defines the names of both layouts (CHAIN.md §1a)"},
	{"internal/testutil/ledgertest", "permanent: a test helper that writes and splits the fixtures' record files"},
}

// TestNoCodeNamesTheEventsFileOutsideLedger: no package under internal/, cmd/ and pkg/ writes ledger.EventsFile or the
// string "events.jsonl" (or a path that ends in it) outside internal/ledger and its tests, but the packages in
// namesAllowed. Every other reader goes through the ledger package, which knows both layouts of a run's record (the one
// file and the segments of CHAIN.md §1a): a package that opens or stats events.jsonl by name reads a split run as
// missing, or worse as its first segment.
func TestNoCodeNamesTheEventsFileOutsideLedger(t *testing.T) {
	root := repoRoot(t)
	const (
		ledgerPath     = "github.com/attention-span-ai/tego/internal/ledger"
		chaincheckPath = "github.com/attention-span-ai/tego/pkg/spec/record/chaincheck"
	)
	found := map[string][]string{} // package directory -> where it names the file
	for _, top := range []string{"internal", "cmd", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if rel == "internal/ledger" || d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			// The names the file gives the ledger and chaincheck packages, if it imports them, and its constants.
			local, chain := "", ""
			for _, spec := range file.Imports {
				p, _ := strconv.Unquote(spec.Path.Value)
				name := pathpkg.Base(p)
				if spec.Name != nil {
					name = spec.Name.Name
				}
				switch p {
				case ledgerPath:
					local = name
				case chaincheckPath:
					chain = name
				}
			}
			consts := fileConstants(file)
			record := func(n ast.Node, what string) {
				at := fset.Position(n.Pos()).String()[len(root)+1:]
				// A file may be listed by itself, a package by its directory.
				for _, key := range []string{rel, filepath.ToSlash(filepath.Dir(rel))} {
					found[key] = append(found[key], at+" "+what)
				}
			}
			// What a call to ledger.RecordDescription returned is words for a message: a variable assigned from it is one too.
			words := map[string]bool{}
			isDescription := func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return false
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return false
				}
				id, isID := sel.X.(*ast.Ident)
				return isID && local != "" && id.Name == local && sel.Sel.Name == "RecordDescription"
			}
			ast.Inspect(file, func(n ast.Node) bool {
				if as, ok := n.(*ast.AssignStmt); ok && len(as.Rhs) == 1 && len(as.Lhs) == 1 && isDescription(as.Rhs[0]) {
					if id, ok := as.Lhs[0].(*ast.Ident); ok {
						words[id.Name] = true
					}
				}
				return true
			})
			ast.Inspect(file, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					if id, ok := n.X.(*ast.Ident); ok && local != "" && id.Name == local && n.Sel.Name == "EventsFile" {
						record(n, "ledger.EventsFile")
					}
					if id, ok := n.X.(*ast.Ident); ok && chain != "" && id.Name == chain && n.Sel.Name == "OneFileName" {
						record(n, "chaincheck.OneFileName")
					}
				case *ast.BasicLit, *ast.BinaryExpr, *ast.Ident:
					// A literal, a concatenation that folds to one ("events" + ".jsonl"), or a constant that does.
					if v, ok := foldString(n.(ast.Expr), consts); ok && (v == "events.jsonl" || strings.HasSuffix(v, "/events.jsonl")) {
						record(n, strconv.Quote(v))
					}
				case *ast.CallExpr:
					// The words of RecordDescription are never what an open or a read is given.
					if sel, ok := n.Fun.(*ast.SelectorExpr); ok && opensOrReads(sel) {
						for _, arg := range n.Args {
							ast.Inspect(arg, func(a ast.Node) bool {
								if isDescription(a) {
									record(a, "ledger.RecordDescription given to "+sel.Sel.Name)
								}
								if id, ok := a.(*ast.Ident); ok && words[id.Name] {
									record(a, "a ledger.RecordDescription ("+id.Name+") given to "+sel.Sel.Name)
								}
								return true
							})
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	allowed := map[string]bool{}
	for _, a := range namesAllowed {
		allowed[a.pkg] = true
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(a.pkg))); err != nil {
			t.Errorf("namesAllowed lists %s, which is not a directory: %v", a.pkg, err)
		}
		if len(found[a.pkg]) == 0 {
			t.Errorf("namesAllowed lists %s (%s), which no longer names the events file: remove the entry", a.pkg, a.owner)
		}
	}
	var keys []string
	for key := range found {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if strings.HasSuffix(key, ".go") {
			continue // a file is judged through its package below, unless it is listed itself
		}
		var unlisted []string
		for _, at := range found[key] {
			file, _, _ := strings.Cut(at, ":")
			if !allowed[key] && !allowed[file] {
				unlisted = append(unlisted, at)
			}
		}
		if len(unlisted) > 0 {
			t.Errorf("%s names the run's record file itself, which a split run does not have; read it through internal/ledger "+
				"(Stream, OpenReader, HasRecord, RecordSize, RecordDescription):\n\t%s", key, strings.Join(unlisted, "\n\t"))
		}
	}
}

// repoRoot is the directory of go.mod above the test's working directory.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the test's directory")
		}
		dir = parent
	}
}

// opensOrReads is whether sel names a call that opens, reads, stats or changes a file: os.Open, os.ReadFile, os.Lstat,
// ledger.OpenRegular and the like.
func opensOrReads(sel *ast.SelectorExpr) bool {
	id, ok := sel.X.(*ast.Ident)
	if !ok || (id.Name != "os" && id.Name != "ioutil" && id.Name != "ledger" && id.Name != "unix") {
		return false
	}
	for _, p := range []string{"Open", "Read", "Stat", "Lstat", "Create", "Remove", "Rename", "Write", "Mkdir", "Link", "Symlink", "Chmod"} {
		if strings.HasPrefix(sel.Sel.Name, p) {
			return true
		}
	}
	return false
}

// fileConstants are the string constants a file declares at its top level, folded where they fold.
func fileConstants(file *ast.File) map[string]string {
	consts := map[string]string{}
	for pass := 0; pass < 3; pass++ { // a constant may name an earlier one
		for _, d := range file.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, sp := range gd.Specs {
				vs := sp.(*ast.ValueSpec)
				for i, name := range vs.Names {
					if i < len(vs.Values) {
						if v, ok := foldString(vs.Values[i], consts); ok {
							consts[name.Name] = v
						}
					}
				}
			}
		}
	}
	return consts
}

// foldString is the value of a string literal, of a constant that names one, or of a concatenation of those (go/constant
// folds the sum, as the compiler does); ok is false for anything else.
func foldString(e ast.Expr, consts map[string]string) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		v := constant.MakeFromLiteral(e.Value, token.STRING, 0)
		if v.Kind() != constant.String {
			return "", false
		}
		return constant.StringVal(v), true
	case *ast.Ident:
		v, ok := consts[e.Name]
		return v, ok
	case *ast.ParenExpr:
		return foldString(e.X, consts)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		x, ok1 := foldString(e.X, consts)
		y, ok2 := foldString(e.Y, consts)
		if ok1 && ok2 {
			return x + y, true
		}
	}
	return "", false
}
