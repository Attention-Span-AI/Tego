// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// updateAdmission rewrites testdata/adopt-admission-calls.tsv from the tree (scripts/regen.sh). The file is the
// reviewed list of what each helper reachable from preparation calls outside admission.Check.Run, so the diff of
// the rewrite is what to read: a call that is new there is a check that may sit outside the table.
var updateAdmission = flag.Bool("update-admission", false, "rewrite testdata/adopt-admission-calls.tsv from the tree's reachable helpers")

const admissionFile = "testdata/adopt-admission-calls.tsv"

// readAdmissionInventory parses the file: one line per helper, `package<TAB>file:function<TAB>calls`, the calls a
// JSON array of strings (a call can be a function literal with line breaks). A line sorted into its place and ended
// there, with nothing shared with the lines around it, is what lets two branches that each add a helper merge.
func readAdmissionInventory(data []byte) (map[string]map[string][]string, error) {
	inventory := map[string]map[string][]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		fields := strings.Split(line, "\t")
		var calls []string
		if len(fields) != 3 || json.Unmarshal([]byte(fields[2]), &calls) != nil {
			return nil, fmt.Errorf("malformed admission line %q", line)
		}
		if inventory[fields[0]] == nil {
			inventory[fields[0]] = map[string][]string{}
		}
		if _, dup := inventory[fields[0]][fields[1]]; dup {
			return nil, fmt.Errorf("admission helper %s %s is listed twice", fields[0], fields[1])
		}
		inventory[fields[0]][fields[1]] = calls
	}
	return inventory, nil
}

// TestAdoptionAdmissionChecksStayInTable pins calls in preparation and its
// reachable helpers as a tripwire for checks added outside the admission table.
// The guard covers direct static calls within this package; a check reached
// through an interface value, a function value or another package is not covered
// by the guard and is covered by review. A row or a call the tree no longer has
// fails too, so what a union merge leaves behind is found by this test.
func TestAdoptionAdmissionChecksStayInTable(t *testing.T) {
	hintRegen(t)
	data, err := os.ReadFile(admissionFile)
	if err != nil && !(*updateAdmission && os.IsNotExist(err)) { // regen writes a missing table from the tree
		t.Fatal(err)
	}
	if *updateAdmission {
		writeAdmissionInventory(t, data)
		return
	}
	inventory, err := readAdmissionInventory(data)
	if err != nil {
		t.Fatal(err)
	}
	seenRoots := make(map[string]bool)
	for _, dir := range []string{".", filepath.Join("..", "runtime")} {
		fset := token.NewFileSet()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		// Deliberately inspect all production source files across build tags.
		// The guard follows syntax and never type-checks a selected build.
		packages := make(map[string][]*ast.File)
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			file, err := parser.ParseFile(fset, filepath.Join(dir, entry.Name()), nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			packages[file.Name.Name] = append(packages[file.Name.Name], file)
		}
		for name, files := range packages {
			for _, file := range files {
				for _, decl := range file.Decls {
					if fn, ok := decl.(*ast.FuncDecl); ok {
						if _, root := admissionRootCalls(fset, fn); root {
							seenRoots[fn.Name.Name] = true
						}
					}
				}
			}
			for _, failure := range admissionPackageFailures(fset, files, inventory[name]) {
				t.Error(failure)
			}
		}
	}
	for name := range admissionOutsideCalls {
		if !seenRoots[name] {
			t.Errorf("monitored preparation function %s disappeared; review the admission call graph", name)
		}
	}
	fresh, files := admissionTableOfTree(t)
	_, err = os.Stat(filepath.Join("..", "..", "tools/oss/manifest.txt")) // only the private tree has it
	for _, stale := range staleAdmissionRows(inventory, fresh, files, os.IsNotExist(err)) {
		t.Error(stale)
	}
}

// TestAdoptionAdmissionStructureRejectsNestedChecks exercises cross-file and
// transitive helper discovery, including the reviewer's createScope example.
func TestAdoptionAdmissionStructureRejectsNestedChecks(t *testing.T) {
	for _, invocation := range []string{"scopeResources", "(scopeResources)", "scopeResources[int]", "scopeResources[int, string]"} {
		for _, nested := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/nested=%v", invocation, nested), func(t *testing.T) {
				fset := token.NewFileSet()
				sources := []string{
					"package runtime; func prepare() { a.createScope() }",
					"package runtime; func createScope() error { " + invocation + "(); return nil }",
					"package runtime; func scopeResources() error { createScope(); return nil }",
				}
				inventory := map[string][]string{"helper1.go:createScope": {invocation}, "helper2.go:scopeResources": {"createScope"}}
				parse := func() []*ast.File {
					t.Helper()
					var files []*ast.File
					for i, source := range sources {
						file, err := parser.ParseFile(fset, fmt.Sprintf("helper%d.go", i), source, parser.SkipObjectResolution)
						if err != nil {
							t.Fatal(err)
						}
						files = append(files, file)
					}
					return files
				}
				if failures := admissionPackageFailures(fset, parse(), inventory); len(failures) != 0 {
					t.Fatalf("reviewed cyclic helper graph refused: %v", failures)
				}
				refusal := "if err := newlyAddedAdmissionCheck(); err != nil { return err }; return nil"
				if nested {
					sources[2] = "package runtime; func scopeResources() error { createScope(); " + refusal + " }"
				} else {
					sources[1] = "package runtime; func createScope() error { " + invocation + "(); " + refusal + " }"
				}
				failures := admissionPackageFailures(fset, parse(), inventory)
				if !strings.Contains(strings.Join(failures, "\n"), "newlyAddedAdmissionCheck") {
					t.Fatalf("nested preparation check escaped: %v", failures)
				}
			})
		}
	}
}

func TestAdoptionAdmissionStructureRejectsNewDirectChecks(t *testing.T) {
	for _, tc := range []struct {
		function string
		body     string
	}{
		{"prepareAdmission", "newlyAddedAdmissionCheck()"},
		{"prepareAdmission", "a.checkTreeTasks()"},
		{"prepareAdmission", "check := a.checkTreeTasks; _ = check"},
		{"runAdopt", "newlyAddedAdmissionCheck()"},
		{"identifyForAdoption", "newlyAddedAdmissionCheck()"},
		{"adoptionRules", "newlyAddedAdmissionCheck()"},
		{"pinnedOwner", "newlyAddedAdmissionCheck()"},
		{"adoptOwners", "newlyAddedAdmissionCheck()"},
		{"cmdAdopt", "newlyAddedAdmissionCheck()"},
	} {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "injected.go", "package cli; func "+tc.function+"() { "+tc.body+" }", parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if failures := admissionStructureFailures(fset, file); len(failures) == 0 {
			t.Errorf("new direct preparation check escaped %s: %s", tc.function, tc.body)
		}
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "table.go", `package cli
func prepareAdmission() {
 a.deps.Admission.Add(admission.Check{Name: "new check", Rechecked: true, Run: func() error { return newlyAddedAdmissionCheck() }})
}`, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	if failures := admissionStructureFailures(fset, file); len(failures) != 0 {
		t.Fatalf("table-owned admission check refused: %v", failures)
	}
}

// These are lifecycle, diagnostics and table operations, not permission to call
// arbitrary admission helpers. Every other call in these functions belongs in a
// named Check.Run. prepare's two post-migration assertions retain their existing
// separate purpose and are allowed only after a.move, never before it.
var admissionOutsideCalls = map[string][]string{
	// Identification is a preflight whose same rules are passed as
	// AdoptSpec.Recheck and run by the table's root-identity entry. Pin its
	// composition and command entry too, so a new earlier check cannot escape.
	"cmdAdopt": {
		"fs.IntVar", "fs.StringVar", "fs.BoolVar", "fs.Func", "strconv.ParseUint", "fmt.Errorf",
		"append", "int", "fs.NArg", "message", "flagGiven", "len", "parseRecordMode", "err.Error",
		"adoptPrivileged", "runAdoptRelease", "runAdopt", "sudoSelf",
	},
	"runAdopt": {
		"adoptProc", "time.Now", "identifyForAdoption", "loadMachine", "writeConfigDiagnostics",
		"configRefused", "makeOwnDirs", "adoptPrepare", "t.Owner", "a.cleanup", "fmt.Fprint",
		"adoptNotice", "adoptLimitsNotice", "watchExit", "exits.stop", "adoptRun", "pinnedOwner",
		"a.keyed", "adoptedLine", "a.deps", "ownLogger", "errors.Is", "message", "err.Error",
		"adoptEndLine", "res.RecordErr.Error", "ledgerRootOf", "writeHint", "shortRun",
	},
	"identifyForAdoption": {
		"adopt.Identify", "errors.Is", "message", "fmt.Sprintf", "fmt.Fprintf", "printableExe",
		"record.Printable", "adoptSelf", "err.Error", "adoptionRules", "adoptOwners", "rules",
		"adopt.IsRefusal", "t.Owner", "adoptInvokingUID",
	},
	"adoptionRules": {"adopt.Check", "owners.Admit"},
	"pinnedOwner":   {"rules", "t.Owner", "fmt.Sprintf"},
	"adoptOwners":   {"append", "adoptInvokingUID"},
	"prepareAdoption": {
		"message", "err.Error", "a.admission.Add", "a.admission.Prepare", "a.cleanup",
	},
	// A contract that names business rules is refused before resources or dependencies
	// can be used. This availability-only preflight cannot admit a process.
	"newAdoption": {
		"rt.BusinessRulesConfigured", "errors.New",
		"fmt.Errorf", "deps.Enforce.Tier", "identity.ParseAgentID", "slog.New", "adopt.NewFS",
		"rt.AtTier", "make", "identified.IsZero", "time.Now", "a.deps.Admission.Add", "a.deps.Admission.Prepare",
	},
	"prepareEnforcement": {
		"splitCgroupPath", "string", "filepath.Join", "r.runQueue", "r.runQueue().Lane",
		"r.deps.Enforce.Prepare", "fmt.Errorf", "r.deps.Enforce.Tier", "r.group.Go", "l.RunListener",
		"kr.BPFHash", "dp.DecisionPlane", "a.prepareAdmission", "a.deps.Admission.Add", "a.deps.Admission.Prepare",
		"t.ReapTarget", "a.store.write", "h.Attach", "h.(api.Armer).Arm",
		// explainPrepare only adds words to a Prepare error that is already a refusal (a program the caller may start but not
		// read); it admits and refuses nothing, and the run path calls it the same way.
		"explainPrepare",
	},
	"prepareAdmission": {"a.deps.Admission.Add", "a.r.prepareBaselineRecord", "string", "a.r.deps.Enforce.Tier"},
	"finalAdmission":   {"a.deps.Admission.Recheck"},
	"prepare": {
		"a.deps.Admission.Add", "a.deps.Admission.Prepare", "r.openLedger", "openAdoptStore", "store.claim", "a.createScope", "splitCgroupPath",
		"os.Getpid", "r.anchorFile", "string", "store.write", "a.startReaper", "a.prepareEnforcement",
		"a.move", "time.Now", "fmt.Errorf", "a.startWorkers",
	},
}

var admissionHelperNames = []string{
	"compileAdoptionTable", "selectBackend", "CheckBaselineLaunchRecord", "contractCopy", "anchorPath",
	"captureRecordLocations", "recheckOwnerConfiguration", "validateBaselineLaunch", "baselineLaunchRecord",
	"refuseAdjustable", "adoptionLimits", "checkRootAdmission", "checkConfiguration", "ProbeAnchor",
	"checkTreeTasks", "RecheckBaseline", "checkKeyed", "checkKeyedPaths", "recheckPlaneAdmission",
}

func admissionStructureFailures(fset *token.FileSet, file *ast.File) []string {
	return admissionPackageFailures(fset, []*ast.File{file}, nil)
}

// admissionPackageFailures follows call names conservatively: all declarations
// with a matching name are visited, including methods with different receivers.
// Scanning all package files includes helpers declared outside adopt.go.
func admissionPackageFailures(fset *token.FileSet, files []*ast.File, inventory map[string][]string) []string {
	var failures []string
	for _, fn := range admissionReach(fset, files) {
		allowed, root := admissionRootCalls(fset, fn)
		if !root {
			key := admissionFunctionKey(fset, fn)
			var found bool
			allowed, found = inventory[key]
			if !found {
				// Include the actual calls to make review of a newly reachable helper easy.
				var calls []string
				ast.Inspect(fn.Body, func(node ast.Node) bool {
					if call, ok := node.(*ast.CallExpr); ok {
						calls = append(calls, admissionExpression(fset, call.Fun))
					}
					return true
				})
				slices.Sort(calls)
				calls = slices.Compact(calls)
				encoded, _ := json.Marshal(calls)
				failures = append(failures, fmt.Sprintf("unreviewed reachable helper %q: %s", key, encoded))
				continue
			}
		}
		failures = append(failures, admissionFunctionFailures(fset, fn, allowed, root)...)
	}
	slices.Sort(failures)
	return failures
}

// admissionReach is every function reachable from the roots by a direct call, whether or not it is reviewed.
func admissionReach(fset *token.FileSet, files []*ast.File) []*ast.FuncDecl {
	functions := make(map[string][]*ast.FuncDecl)
	imports := make(map[*ast.FuncDecl]map[string]bool)
	var queue []*ast.FuncDecl
	for _, file := range files {
		aliases := make(map[string]bool)
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				panic(err)
			} // ParseFile already validated the import string.
			name := filepath.Base(path)
			if spec.Name != nil {
				name = spec.Name.Name
			}
			aliases[name] = true
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
				functions[fn.Name.Name] = append(functions[fn.Name.Name], fn)
				imports[fn] = aliases
				if _, root := admissionRootCalls(fset, fn); root {
					queue = append(queue, fn)
				}
			}
		}
	}
	seen := make(map[*ast.FuncDecl]bool)
	var reached []*ast.FuncDecl
	for len(queue) > 0 {
		fn := queue[0]
		queue = queue[1:]
		if seen[fn] {
			continue
		}
		seen[fn] = true
		reached = append(reached, fn)
		// Follow every direct call, even calls in table-owned Run bodies. The latter
		// bodies are excluded only when checking calls outside the table below.
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok {
				name := admissionCalleeName(call.Fun, imports[fn])
				queue = append(queue, functions[name]...)
			}
			return true
		})
	}
	return reached
}

// Parentheses and generic instantiation retain a direct call's static name.
func admissionCalleeName(expr ast.Expr, imports map[string]bool) string {
	switch callee := expr.(type) {
	case *ast.ParenExpr:
		return admissionCalleeName(callee.X, imports)
	case *ast.IndexExpr:
		return admissionCalleeName(callee.X, imports)
	case *ast.IndexListExpr:
		return admissionCalleeName(callee.X, imports)
	case *ast.Ident:
		return callee.Name
	case *ast.SelectorExpr:
		if qualifier, ok := callee.X.(*ast.Ident); ok && qualifier.Obj == nil && imports[qualifier.Name] {
			return ""
		}
		return callee.Sel.Name
	}
	return ""
}

func admissionRootCalls(fset *token.FileSet, fn *ast.FuncDecl) ([]string, bool) {
	if fn.Recv != nil && admissionExpression(fset, fn.Recv.List[0].Type) != "*adoption" {
		return nil, false
	}
	allowed, root := admissionOutsideCalls[fn.Name.Name]
	return allowed, root
}

func admissionFunctionKey(fset *token.FileSet, fn *ast.FuncDecl) string {
	receiver := ""
	if fn.Recv != nil {
		receiver = admissionExpression(fset, fn.Recv.List[0].Type) + "."
	}
	return filepath.Base(fset.Position(fn.Pos()).Filename) + ":" + receiver + fn.Name.Name
}

func admissionFunctionFailures(fset *token.FileSet, fn *ast.FuncDecl, allowed []string, pinReferences bool) []string {
	var failures []string

	tableRuns, moved := admissionTableRuns(fset, fn)
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		if node == nil {
			return false
		}
		for _, run := range tableRuns {
			if node.Pos() >= run.Pos() && node.End() <= run.End() {
				return false
			}
		}
		// These assertions detect changes after migration. They are not
		// preparation admission and must not become pre-move exceptions.
		postMove := fn.Name.Name == "prepare" && moved != token.NoPos && node.Pos() > moved
		if ident, ok := node.(*ast.Ident); ok && pinReferences && slices.Contains(admissionHelperNames, ident.Name) {
			if !postMove || (ident.Name != "RecheckBaseline" && ident.Name != "checkKeyedPaths") {
				failures = append(failures, fmt.Sprintf("%s: %s references admitting helper %s outside admission.Check.Run", fset.Position(node.Pos()), fn.Name.Name, ident.Name))
			}
		}
		if call, ok := node.(*ast.CallExpr); ok {
			callee := admissionExpression(fset, call.Fun)
			if postMove && (callee == "r.rt.RecheckBaseline" || callee == "a.checkKeyedPaths") {
				return true
			}
			if !slices.Contains(allowed, callee) {
				failures = append(failures, fmt.Sprintf("%s: %s calls %s outside admission.Check.Run; classify new admitting checks in the table", fset.Position(call.Pos()), fn.Name.Name, callee))
			}
		}
		return true
	})
	return failures
}

func admissionExpression(fset *token.FileSet, expr ast.Expr) string {
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, fset, expr); err != nil {
		return "<unprintable expression>"
	}
	return strings.TrimSpace(buf.String())
}

// admissionTableRuns is the Run bodies of the admission.Check literals a function adds to the table, and where
// its a.move call ends.
func admissionTableRuns(fset *token.FileSet, fn *ast.FuncDecl) (tableRuns []ast.Node, moved token.Pos) {
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		callee := admissionExpression(fset, call.Fun)
		if callee == "a.move" {
			moved = call.End()
		}
		if callee != "a.admission.Add" && callee != "a.deps.Admission.Add" && callee != "checks.Add" {
			return true
		}
		for _, arg := range call.Args {
			literal, ok := arg.(*ast.CompositeLit)
			if !ok || admissionExpression(fset, literal.Type) != "admission.Check" {
				continue
			}
			for _, element := range literal.Elts {
				field, ok := element.(*ast.KeyValueExpr)
				if ok && admissionExpression(fset, field.Key) == "Run" {
					tableRuns = append(tableRuns, field.Value)
				}
			}
		}
		return true
	})
	return tableRuns, moved
}

// staleAdmissionRows is the table's rows and calls the tree no longer has: a helper no root reaches, or a call its
// helper no longer makes. Union merges make such rows (one branch drops a row, another adds one beside it), and a
// stale row is an allowance waiting for a helper of the same name. The public export leaves private files out, so
// there a row whose file is missing is not stale; in the private tree that file was renamed or deleted, and it is.
func staleAdmissionRows(listed, fresh map[string]map[string][]string, files map[string]map[string]bool, public bool) []string {
	var stale []string
	for _, name := range slices.Sorted(maps.Keys(listed)) {
		for _, key := range slices.Sorted(maps.Keys(listed[name])) {
			calls, reached := fresh[name][key]
			if !reached {
				if !public || files[name][strings.Split(key, ":")[0]] {
					stale = append(stale, fmt.Sprintf("stale admission row %s %s: no root reaches that helper now", name, key))
				}
				continue
			}
			for _, call := range listed[name][key] {
				if !slices.Contains(calls, call) {
					stale = append(stale, fmt.Sprintf("stale admission call %s %s: the helper no longer calls %s", name, key, call))
				}
			}
		}
	}
	return stale
}

// writeAdmissionInventory is updateAdmission's rewrite: the table admissionTableOfTree finds, one sorted line per
// helper. It logs a "REGEN:" line for each helper added, removed or changed, and for each call it adds.
func writeAdmissionInventory(t *testing.T, old []byte) {
	t.Helper()
	fresh, _ := admissionTableOfTree(t)
	previous, err := readAdmissionInventory(old)
	switch {
	case len(old) == 0:
		t.Logf("REGEN: admission table written from the tree: there was none")
		previous = fresh
	case err != nil:
		// A damaged file (two lines of one helper after a union merge) is rewritten whole; one line says so, since a
		// line per helper "added" would bury what changed. The file's diff is the review.
		t.Logf("REGEN: admission table rewritten whole: %v", err)
		previous = fresh
	}
	for _, name := range slices.Sorted(maps.Keys(fresh)) {
		for _, key := range slices.Sorted(maps.Keys(fresh[name])) {
			was, had := previous[name][key]
			switch {
			case !had:
				t.Logf("REGEN: admission helper added: %s %s calls %v", name, key, fresh[name][key])
			case !slices.Equal(was, fresh[name][key]):
				for _, call := range fresh[name][key] {
					if !slices.Contains(was, call) {
						t.Logf("REGEN: admission helper %s %s gains the call %s", name, key, call)
					}
				}
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(previous)) {
		for _, key := range slices.Sorted(maps.Keys(previous[name])) {
			if _, ok := fresh[name][key]; !ok {
				t.Logf("REGEN: admission helper removed: %s %s", name, key)
			}
		}
	}
	out, err := formatAdmissionInventory(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, old) {
		if err := os.WriteFile(admissionFile, out, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// admissionTableOfTree is the table the tree makes: for each package, every helper reachable from the roots that
// is not itself a root, with the calls it makes outside the table's Run bodies. files is each package's source
// file names.
func admissionTableOfTree(t *testing.T) (table map[string]map[string][]string, files map[string]map[string]bool) {
	t.Helper()
	table, files = map[string]map[string][]string{}, map[string]map[string]bool{}
	for _, dir := range []string{".", filepath.Join("..", "runtime")} {
		fset := token.NewFileSet()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		packages := make(map[string][]*ast.File)
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			file, err := parser.ParseFile(fset, filepath.Join(dir, entry.Name()), nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			packages[file.Name.Name] = append(packages[file.Name.Name], file)
			if files[file.Name.Name] == nil {
				files[file.Name.Name] = map[string]bool{}
			}
			files[file.Name.Name][entry.Name()] = true
		}
		for name, pkgFiles := range packages {
			for _, fn := range admissionReach(fset, pkgFiles) {
				if _, root := admissionRootCalls(fset, fn); root {
					continue
				}
				runs, _ := admissionTableRuns(fset, fn)
				var calls []string
				ast.Inspect(fn.Body, func(node ast.Node) bool {
					if node == nil {
						return false
					}
					for _, run := range runs {
						if node.Pos() >= run.Pos() && node.End() <= run.End() {
							return false
						}
					}
					if call, ok := node.(*ast.CallExpr); ok {
						calls = append(calls, admissionExpression(fset, call.Fun))
					}
					return true
				})
				slices.Sort(calls)
				calls = slices.Compact(calls)
				if table[name] == nil {
					table[name] = map[string][]string{}
				}
				table[name][admissionFunctionKey(fset, fn)] = calls
			}
		}
	}
	return table, files
}

// formatAdmissionInventory is the file's bytes for a table: one sorted line per helper (see readAdmissionInventory).
func formatAdmissionInventory(table map[string]map[string][]string) ([]byte, error) {
	var lines []string
	for name, helpers := range table {
		for key, calls := range helpers {
			var value bytes.Buffer
			enc := json.NewEncoder(&value)
			enc.SetEscapeHTML(false)
			if err := enc.Encode(append([]string{}, calls...)); err != nil {
				return nil, err
			}
			lines = append(lines, name+"\t"+key+"\t"+string(bytes.TrimSpace(value.Bytes())))
		}
	}
	slices.Sort(lines)
	return []byte(strings.Join(lines, "\n") + "\n"), nil
}

// The table survives its own format: a helper with no call, a call that is a function literal with line breaks and
// tabs, and the order the lines are written in. A file that lists a helper twice (what a union merge of two edits
// leaves) or holds a line that is not one is refused.
func TestAdmissionTableFileRoundTripsAndRefusesWhatAMergeLeaves(t *testing.T) {
	table := map[string]map[string][]string{
		"runtime": {"b.go:two": nil, "a.go:one": {"f", "func() {\n\treturn\n}"}},
		"cli":     {"x.go:*T.run": {"g"}},
	}
	data, err := formatAdmissionInventory(table)
	if err != nil {
		t.Fatal(err)
	}
	if want := "cli\tx.go:*T.run\t[\"g\"]\nruntime\ta.go:one\t[\"f\",\"func() {\\n\\treturn\\n}\"]\nruntime\tb.go:two\t[]\n"; string(data) != want {
		t.Fatalf("file is\n%s\nwant\n%s", data, want)
	}
	back, err := readAdmissionInventory(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(back) != 2 || len(back["runtime"]) != 2 || len(back["runtime"]["b.go:two"]) != 0 || back["runtime"]["a.go:one"][1] != table["runtime"]["a.go:one"][1] {
		t.Errorf("read back %v, want %v", back, table)
	}
	for name, bad := range map[string]string{
		"a helper twice":  "cli\tx.go:run\t[\"a\"]\ncli\tx.go:run\t[\"b\"]\n",
		"a short line":    "cli\tx.go:run\n",
		"calls not JSON":  "cli\tx.go:run\tf, g\n",
		"a doubled blank": "cli\tx.go:run\t[]\n\n",
	} {
		if _, err := readAdmissionInventory([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// What a union merge leaves in the table fails the check: a row of a helper no root reaches, a call its helper no
// longer makes, and a row whose file is gone (one branch renamed it). The public export leaves the last one alone,
// since the file may be a private one it does not carry. A current row passes.
func TestStaleAdmissionRowsAreFound(t *testing.T) {
	fresh := map[string]map[string][]string{"cli": {"a.go:kept": {"f", "g"}}}
	files := map[string]map[string]bool{"cli": {"a.go": true, "b.go": true}}
	listed := map[string]map[string][]string{"cli": {
		"a.go:kept":    {"f", "gone"},
		"b.go:dropped": {"f"},
		"old.go:moved": {"f"},
	}}
	inBoth := []string{
		"stale admission call cli a.go:kept: the helper no longer calls gone",
		"stale admission row cli b.go:dropped: no root reaches that helper now",
	}
	private := append(slices.Clone(inBoth), "stale admission row cli old.go:moved: no root reaches that helper now")
	if got := staleAdmissionRows(listed, fresh, files, false); !slices.Equal(got, private) {
		t.Errorf("private tree: stale rows %q, want %q", got, private)
	}
	if got := staleAdmissionRows(listed, fresh, files, true); !slices.Equal(got, inBoth) {
		t.Errorf("public tree: stale rows %q, want %q", got, inBoth)
	}
	if got := staleAdmissionRows(fresh, fresh, files, false); len(got) != 0 {
		t.Errorf("the tree's own table is stale: %q", got)
	}
}
