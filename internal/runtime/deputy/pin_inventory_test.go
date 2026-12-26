// SPDX-License-Identifier: AGPL-3.0-only

package deputy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestFilteredGoProcessesInstallThroughThePin: a Go process that runs under a filter which kills (or traps) on a call it
// does not list must pin its runtime's GOMAXPROCS before the filter goes on, or the runtime's own CPU-count refresh
// (sched_getaffinity, then an open and pread64 of the cgroup's cpu.max, on its first pass and about once a second:
// Go 1.25 and later) can fall under the filter and kill it (public issue 104). The deputy is the one such process in
// the tree: every other filter this tree installs (the run's listener filter, the observe filter, the doctor's probes)
// answers a call it names with a notification or an errno and allows the rest, and those are installed on one thread
// of a process that is about to exec. This test holds both halves of that.
//
// First, in this package: seccomp(SET_MODE_FILTER) is made in seccompTSync alone, which only installTSync calls in
// non-test code, and installTSync's first statement is pinRuntime().
//
// Second, in the tree: no other non-test file names a killing or trapping seccomp action or the TSYNC flag. A file
// that must be added to the list below installs a filter of that kind, and has to go through the pin (a filter in
// another package: call this package's helper, or pin the same way and extend the stacked-filter test over it).
func TestFilteredGoProcessesInstallThroughThePin(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	var installFirst string
	callsOf := map[string][]string{} // callee -> the functions that call it
	seccompIn := map[string]bool{}   // functions that name unix.SYS_SECCOMP
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					if id, ok := x.Fun.(*ast.Ident); ok {
						callsOf[id.Name] = append(callsOf[id.Name], fd.Name.Name)
					}
				case *ast.SelectorExpr:
					if id, ok := x.X.(*ast.Ident); ok && id.Name == "unix" && x.Sel.Name == "SYS_SECCOMP" {
						seccompIn[fd.Name.Name] = true
					}
				}
				return true
			})
			if fd.Name.Name == "installTSync" && len(fd.Body.List) > 0 {
				if es, ok := fd.Body.List[0].(*ast.ExprStmt); ok {
					if call, ok := es.X.(*ast.CallExpr); ok {
						if id, ok := call.Fun.(*ast.Ident); ok {
							installFirst = id.Name
						}
					}
				}
			}
		}
	}
	if len(seccompIn) != 1 || !seccompIn["seccompTSync"] {
		t.Errorf("seccomp(2) is named in %v, want seccompTSync alone", keys(seccompIn))
	}
	if got := callsOf["seccompTSync"]; len(got) != 1 || got[0] != "installTSync" {
		t.Errorf("seccompTSync is called from %v, want installTSync alone (it installs a filter with no pin)", got)
	}
	if installFirst != "pinRuntime" {
		t.Errorf("installTSync's first statement calls %q, want pinRuntime", installFirst)
	}
	if got := callsOf["pinRuntime"]; len(got) != 1 || got[0] != "installTSync" {
		t.Errorf("pinRuntime is called from %v, want installTSync alone", got)
	}

	root := moduleRoot(t)
	killing := regexp.MustCompile(`SECCOMP_RET_(KILL|TRAP|TRACE)|SECCOMP_FILTER_FLAG_TSYNC`)
	allowed := map[string]bool{
		"internal/runtime/deputy/filter.go": true,
		"internal/runtime/deputy/server.go": true,
	}
	for _, top := range []string{"cmd", "internal", "pkg", "tools"} {
		_ = filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			b, rerr := os.ReadFile(path)
			if rerr != nil {
				t.Errorf("%s: %v", rel, rerr)
				return nil
			}
			if m := killing.Find(b); m != nil && !allowed[rel] {
				t.Errorf("%s names %q: a filter that kills or traps must install through this package's installTSync (it pins the Go runtime's GOMAXPROCS first, public issue 104), or pin the same way and be added to this test", rel, m)
			}
			return nil
		})
	}
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// moduleRoot is the directory of go.mod above this package.
func moduleRoot(t *testing.T) string {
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
			t.Fatal("no go.mod above the package")
		}
		dir = parent
	}
}
