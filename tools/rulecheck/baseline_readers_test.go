// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// updateReaders rewrites baseline_readers.txt from the tree (scripts/regen.sh). It changes only what the tree
// decides: a row's count, a row whose site is gone, and a new site in a function that already has a row, which
// takes that function's route. A site in a function with no row names no route and is left for a person: the
// route is the reviewed claim that an exercised test reaches the reader.
var updateReaders = flag.Bool("update-readers", false, "rewrite baseline_readers.txt from the tree's reader sites")

// This deliberately over-approximates readers: construction sites, generic byte
// offsets and baseline summary fields are inventoried too. Parse every build tag,
// like isocheck, so an inactive platform cannot hide a new ingress. Counts catch
// added sites within an already inventoried function as well as new functions.
func TestBaselineReaderInventory(t *testing.T) {
	hintRegen(t)
	root := "../.."
	sites, tests, err := baselineReaderSites(root)
	if err != nil {
		t.Fatal(err)
	}
	if *updateReaders {
		updateReaderInventory(t, root, sites)
		return
	}
	data, err := os.ReadFile("baseline_readers.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, rows, err := parseReaderRows(string(data))
	if err != nil {
		t.Fatal(err)
	}
	inventory := map[string]bool{}
	for _, row := range rows {
		if inventory[row.site] {
			t.Errorf("duplicate inventory entry %s", row.site)
		}
		inventory[row.site] = true
		if !tests[row.route] {
			t.Errorf("inventory route test does not exist: %s", row.route)
		}
		if found, ok := sites[row.site]; ok {
			if found != row.count {
				t.Errorf("reader sites changed: %s count=%d want=%d; exercise the new route and update baseline_readers.txt", row.site, found, row.count)
			}
		} else if readerRowStale(root, row.site) {
			t.Errorf("stale reader inventory: %s", row.site)
		}
	}
	for site, n := range sites {
		if !inventory[site] {
			t.Errorf("unregistered reader: %s\t%d; add an exercised route test and its mapping to tools/rulecheck/baseline_readers.txt", site, n)
		}
	}
}

// readerRow is one row of baseline_readers.txt: a site, how many reads it has and the test that reaches it.
type readerRow struct {
	site  string
	count int
	route string
}

// parseReaderRows reads baseline_readers.txt: the comments and blank lines, and the rows. The check and the rewrite
// both read the file through it, so a damaged row (a lost tab, a conflict marker) is refused by both, every one with
// its line number: the rewrite once took it for a comment, kept it above the rows and ended well.
func parseReaderRows(data string) (comments []string, rows []readerRow, err error) {
	var bad []error
	for i, line := range strings.Split(strings.TrimSuffix(data, "\n"), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			comments = append(comments, line)
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 3 || slices.Contains(fields, "") {
			bad = append(bad, fmt.Errorf("baseline_readers.txt:%d: a row is a site, a count and a route test with one tab between them: %q", i+1, line))
			continue
		}
		n, err := strconv.Atoi(fields[1])
		if err != nil || n < 1 {
			bad = append(bad, fmt.Errorf("baseline_readers.txt:%d: the count %q is not a number of reads: %q", i+1, fields[1], line))
			continue
		}
		rows = append(rows, readerRow{fields[0], n, fields[2]})
	}
	return comments, rows, errors.Join(bad...)
}

// readerRowStale says whether the row of a site the tree does not have is stale. It always is in the private tree,
// where a missing source file was renamed or deleted. The public export leaves private source files out, so there
// (it has no tools/oss/manifest.txt) a row whose file is missing is not stale.
func readerRowStale(root, site string) bool {
	_, manifestErr := os.Stat(filepath.Join(root, "tools/oss/manifest.txt"))
	_, sourceErr := os.Stat(filepath.Join(root, strings.Split(site, ":")[0]))
	return !os.IsNotExist(manifestErr) || !os.IsNotExist(sourceErr)
}

func receiverName(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.StarExpr:
		return receiverName(e.X)
	case *ast.IndexExpr:
		return receiverName(e.X)
	case *ast.IndexListExpr:
		return receiverName(e.X)
	default:
		return fmt.Sprintf("%T", e)
	}
}

// Propagate named aliases, structs carrying evidence, evidence-returning helpers
// and global destinations. Names are intentionally over-approximated across
// packages, so an alias or helper cannot hide a reader from syntax discovery.

func baselineImports(f *ast.File) map[string]string {
	out := map[string]string{}
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		for _, marker := range []string{"/internal/", "/pkg/"} {
			if at := strings.Index(path, marker); at >= 0 {
				rel := path[at+1:]
				name := filepath.Base(rel)
				if imp.Name != nil {
					name = imp.Name.Name
				}
				out[name] = rel
			}
		}
	}
	return out
}

func baselineCarriers(root string) (map[string]bool, error) {
	carriers := map[string]bool{}
	for _, name := range []string{"Baseline", "BaselineSource", "BaselineRule", "BaselineOrigin", "RunStartPayload"} {
		carriers["pkg/spec/record:"+name] = true
	}
	type source struct {
		file    *ast.File
		pkg     string
		imports map[string]string
	}
	var files []source
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "archive", "vendor", "testdata", ".claude", "rust":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		files = append(files, source{f, filepath.ToSlash(rel), baselineImports(f)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	has := func(node ast.Node, f source) bool {
		found := false
		if node != nil {
			ast.Inspect(node, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.Field:
					if baselineJSONTag(n.Tag) {
						found = true
					}
				case *ast.Ident:
					if carriers[f.pkg+":"+n.Name] {
						found = true
					}
				case *ast.SelectorExpr:
					if id, ok := n.X.(*ast.Ident); ok && f.imports[id.Name] != "" && carriers[f.imports[id.Name]+":"+n.Sel.Name] {
						found = true
					}
				}
				return true
			})
		}
		return found
	}
	for _, f := range files {
		if f.imports["."] == "pkg/spec/record" {
			for _, name := range []string{"Baseline", "BaselineSource", "BaselineRule", "BaselineOrigin", "RunStartPayload"} {
				carriers[f.pkg+":"+name] = true
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, f := range files {
			add := func(name string) {
				key := f.pkg + ":" + name
				if !carriers[key] {
					carriers[key] = true
					changed = true
				}
			}
			for _, d := range f.file.Decls {
				switch d := d.(type) {
				case *ast.GenDecl:
					for _, spec := range d.Specs {
						switch spec := spec.(type) {
						case *ast.TypeSpec:
							if has(spec.Type, f) {
								add(spec.Name.Name)
							}
						case *ast.ValueSpec:
							carries := has(spec.Type, f)
							for _, value := range spec.Values {
								carries = carries || has(value, f)
							}
							if carries {
								for _, id := range spec.Names {
									add(id.Name)
								}
							}
						}
					}
				case *ast.FuncDecl:
					if d.Type.Results != nil && has(d.Type.Results, f) {
						add(d.Name.Name)
					}
				}
			}
		}
	}
	return carriers, nil
}

func baselineJSONTag(tag *ast.BasicLit) bool {
	if tag == nil {
		return false
	}
	value, err := strconv.Unquote(tag.Value)
	if err != nil {
		return false
	}
	for _, key := range []string{"baseline", "effective_hash", "contract_hash", "source_contract", "effective_contract", "evidence_sha256", "fact_sha256"} {
		if strings.Contains(strings.ToLower(value), `json:"`+key) {
			return true
		}
	}
	return false
}

// Unknown destinations include generic receivers, local any values and function
// literals. Their declarations and calls are conservative sites even when no
// baseline type is spelled there. JSON decoder selectors are inventoried in all
// contexts, including the codec itself; there is no destination-type guess.
// Follow unknown destination types and decoder values across declarations and
// imports. Like evidence carriers, names are conservative within each package;
// local declarations are included so moving an alias into a function cannot hide it.
func baselineIndirectContexts(root string) (map[string]bool, error) {
	type source struct {
		file    *ast.File
		pkg     string
		imports map[string]string
	}
	var files []source
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "archive", "vendor", "testdata", ".claude", "rust":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		files = append(files, source{f, filepath.ToSlash(rel), baselineImports(f)})
		return nil
	})
	if err != nil {
		return nil, err
	}

	types, decoders := map[string]bool{}, map[string]bool{}
	has := func(node ast.Node, f source, names map[string]bool, typeContext bool) bool {
		found := false
		if b, typed := node.(*ast.BlockStmt); node == nil || typed && b == nil {
			return false // no node, or the nil body of a function the assembler provides
		}
		ast.Inspect(node, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.Ident:
				found = found || typeContext && n.Name == "any" || names[f.pkg+":"+n.Name]
			case *ast.InterfaceType:
				found = found || typeContext
			case *ast.SelectorExpr:
				if !typeContext {
					switch n.Sel.Name {
					case "Unmarshal", "UnmarshalRead", "UnmarshalDecode", "Decode":
						found = true
					}
				}
				if id, ok := n.X.(*ast.Ident); ok && f.imports[id.Name] != "" {
					found = found || names[f.imports[id.Name]+":"+n.Sel.Name]
				}
			}
			return true
		})
		return found
	}
	valueHas := func(expr ast.Expr, f source) bool {
		for {
			if p, ok := expr.(*ast.ParenExpr); ok {
				expr = p.X
			} else {
				break
			}
		}
		switch expr.(type) {
		case *ast.Ident, *ast.SelectorExpr, *ast.FuncLit:
			return has(expr, f, decoders, false)
		}
		return false
	}
	for changed := true; changed; {
		changed = false
		for _, f := range files {
			add := func(names map[string]bool, name string) {
				key := f.pkg + ":" + name
				if !names[key] {
					names[key] = true
					changed = true
				}
			}
			ast.Inspect(f.file, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.FuncDecl:
					// Named decoding helpers can be assigned to function values.
					// Seed their names and iterate so aliases and forwarding
					// helpers retain decoder context without destination syntax.
					if has(n.Body, f, nil, false) || baselineUnknownContext(n.Type) && has(n.Body, f, decoders, false) {
						add(decoders, n.Name.Name)
					}
				case *ast.TypeSpec:
					_, iface := n.Type.(*ast.InterfaceType)
					// Imported interface types may come from dependencies outside
					// this syntax walk. Treat every alias conservatively.
					if n.Assign.IsValid() || iface && has(n.Type, f, types, true) {
						add(types, n.Name.Name)
					}
				case *ast.ValueSpec:
					found := false
					for _, v := range n.Values {
						found = found || valueHas(v, f)
					}
					if found {
						for _, id := range n.Names {
							add(decoders, id.Name)
						}
					}
				case *ast.AssignStmt:
					found := false
					for _, v := range n.Rhs {
						found = found || valueHas(v, f)
					}
					if found {
						for _, v := range n.Lhs {
							if id, ok := v.(*ast.Ident); ok {
								add(decoders, id.Name)
							}
						}
					}
				}
				return true
			})
		}
	}
	indirect := types
	for key := range decoders {
		indirect[key] = true
	}

	return indirect, nil
}

func baselineUnknownContext(decl ast.Node) bool {
	unknown := false
	if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv != nil {
		ast.Inspect(fn.Recv, func(n ast.Node) bool {
			switch n.(type) {
			case *ast.IndexExpr, *ast.IndexListExpr:
				unknown = true
			}
			return true
		})
	}
	ast.Inspect(decl, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncType:
			if n.TypeParams != nil {
				unknown = true
			}
		case *ast.TypeSpec:
			if n.TypeParams != nil {
				unknown = true
			}
		case *ast.Ident:
			if n.Name == "any" {
				unknown = true
			}
		case *ast.InterfaceType:
			unknown = true
		}
		return true
	})
	return unknown
}

func TestBaselineUntypedDecodingHelpers(t *testing.T) {
	root := t.TempDir()
	source := `package probe
import "encoding/json"
func decodeAgain[T any](raw []byte, dst *T) error { return json.Unmarshal(raw,dst) }
func decodeUntyped(raw []byte, dst any) error { return json.Unmarshal(raw,dst) }
var decodeValue = func(raw []byte,dst any) error {return decodeUntyped(raw,dst)}
func carrier(v any) {}
func ordinary(raw []byte, dst *string) error { return json.Unmarshal(raw,dst) }
func localAny(raw []byte) (any,error) { var dst any; err:=json.Unmarshal(raw,&dst); return dst,err }
type decoder[T any] struct{}
func (d decoder[T]) decode(raw []byte,dst *T) error {return json.Unmarshal(raw,dst)}
func forward[T any](raw []byte,dst *T) error {return decodeAgain(raw,dst)}
`
	if err := os.WriteFile(filepath.Join(root, "probe.go"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	sites, _, err := baselineReaderSites(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"decodeAgain", "decodeUntyped", "ordinary", "localAny", "decoder.decode"} {
		if sites["probe.go:"+name+":json-decode"] != 1 {
			t.Errorf("JSON helper %s was not inventoried", name)
		}
	}
	if sites["probe.go:carrier:untyped-context"] != 1 || sites["probe.go:declarations:untyped-context"] < 2 || sites["probe.go:declarations:evidence-call"] != 1 {
		t.Error("untyped declarations and function values were not inventoried")
	}
	if sites["probe.go:forward:untyped-context"] != 1 {
		t.Error("forwarding generic helper was not inventoried")
	}
}

func baselineReaderSites(root string) (map[string]int, map[string]bool, error) {
	carriers, err := baselineCarriers(root)
	if err != nil {
		return nil, nil, err
	}
	indirect, err := baselineIndirectContexts(root)
	if err != nil {
		return nil, nil, err
	}
	sites := map[string]int{}
	tests := map[string]bool{}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "archive", "vendor", "testdata", ".claude", "rust":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		isTest := strings.HasSuffix(rel, "_test.go")
		aliases := map[string]bool{}
		imports := baselineImports(f)
		for _, imp := range f.Imports {
			name, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			if strings.HasSuffix(name, "/pkg/spec/record") {
				alias := "record"
				if imp.Name != nil {
					alias = imp.Name.Name
				}
				aliases[alias] = true
			}
		}
		for _, decl := range f.Decls {
			name := "declarations"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				name = fn.Name.Name
				if isTest {
					if fn.Recv == nil && name != "TestMain" && strings.HasPrefix(name, "Test") {
						tests[rel+":"+name] = true
					}
					continue
				}
				if fn.Recv != nil {
					name = receiverName(fn.Recv.List[0].Type) + "." + name
				}
			} else if isTest {
				continue
			}

			unknown := baselineUnknownContext(decl)
			ast.Inspect(decl, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && indirect[filepath.ToSlash(filepath.Dir(rel))+":"+id.Name] {
					unknown = true
				}
				if sel, ok := n.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && imports[id.Name] != "" && indirect[imports[id.Name]+":"+sel.Sel.Name] {
						unknown = true
					}
				}
				return true
			})
			ast.Inspect(decl, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.BasicLit:
					if node.Kind == token.STRING {
						value, _ := strconv.Unquote(node.Value)
						switch value {
						case "run_start":
							sites[rel+":"+name+":run-start-kind"]++
						case "events.jsonl":
							sites[rel+":"+name+":ledger-file"]++
						}
					}
				case *ast.IndexExpr:
					if key, ok := node.Index.(*ast.BasicLit); ok && key.Kind == token.STRING {
						value, _ := strconv.Unquote(key.Value)
						switch value {
						case "baseline", "effective_hash", "contract_hash", "baseline_sha256", "baseline_evidence_sha256":
							sites[rel+":"+name+":evidence-map"]++
						}
					}
				case *ast.Field:
					if baselineJSONTag(node.Tag) {
						sites[rel+":"+name+":evidence-tag"]++
					}
				case *ast.Ident:
					if node.Name == "controlScan" {
						sites[rel+":"+name+":offset-helper"]++
					}
					if filepath.Dir(rel) == "internal/ledger" && node.Name == "EventsFile" {
						sites[rel+":"+name+":ledger-file"]++
					}
				}
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				kind := ""
				if id, ok := sel.X.(*ast.Ident); ok && aliases[id.Name] {
					switch sel.Sel.Name {
					case "Baseline", "BaselineSource", "BaselineRule", "BaselineOrigin":
						kind = "typed-evidence"
					case "RunStartPayload":
						kind = "run-start-payload"
					case "KindRunStart":
						kind = "run-start-kind"
					}
				}
				switch sel.Sel.Name {
				case "EventsFile":
					kind = "ledger-file"
				case "Baseline", "BaselineSHA256", "EffectiveHash", "SourceContract", "EffectiveContract", "EvidenceSHA256", "FactSHA256":
					if kind == "" {
						kind = "evidence-field"
					}
				case "AllEvents", "loadWindow", "lineOffset":
					kind = "offset-helper"
				case "ReadAt", "Pread", "Preadv", "Preadv2", "Seek", "NewSectionReader", "LinesFrom", "Backward":
					kind = "offset-read"
				}
				if kind != "" {
					sites[rel+":"+name+":"+kind]++
				}
				return true
			})
			ast.Inspect(decl, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && carriers[filepath.Dir(rel)+":"+id.Name] {
					sites[rel+":"+name+":carrier-reference"]++
				}
				if sel, ok := n.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && imports[id.Name] != "" && carriers[imports[id.Name]+":"+sel.Sel.Name] {
						sites[rel+":"+name+":carrier-reference"]++
					}
				}
				return true
			})
			if unknown {
				sites[rel+":"+name+":untyped-context"]++
			}
			relevant := sites[rel+":"+name+":carrier-reference"] > 0 || sites[rel+":"+name+":typed-evidence"] > 0 || sites[rel+":"+name+":run-start-payload"] > 0 || sites[rel+":"+name+":evidence-field"] > 0
			ast.Inspect(decl, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if relevant {
					switch sel.Sel.Name {
					case "V", "Mode", "SHA256", "OwnerUID", "Home", "OwnerKnown", "Sources", "ProtectedOwnerLayer", "Rules", "SourceContract", "EffectiveContract", "Replay", "FactSHA256", "EvidenceSHA256", "Layer", "File", "State", "Bytes", "ID", "Key", "Value", "Expanded", "Rule", "EmptyReason", "Tier", "Plane", "Held", "ImageMode", "Operations", "Conditions", "Limits", "Line":
						sites[rel+":"+name+":evidence-member"]++

					}
				}
				// A JSON decoder's destination may be hidden behind a type
				// parameter, alias or any. Inventory its selector regardless
				// of whether this declaration already names evidence.
				switch sel.Sel.Name {
				case "Unmarshal", "UnmarshalRead", "UnmarshalDecode", "Decode":
					sites[rel+":"+name+":json-decode"]++
				}
				if sel.Sel.Name == "DecodePayload" {
					sites[rel+":"+name+":payload-decode"]++
				}
				return true
			})
			// Shared offset helpers also create reread sites without another I/O call.
			ast.Inspect(decl, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				// Every call in an evidence-bearing or unknown-type context
				// is a potential decode, including inferred, parenthesized,
				// method and function-value calls. No callee inference can
				// hide an additional call at an already inventoried reader.
				if relevant || unknown {
					sites[rel+":"+name+":evidence-call"]++
				}
				fun := call.Fun
			unwrap:
				for {
					switch f := fun.(type) {
					case *ast.ParenExpr:
						fun = f.X
					case *ast.IndexExpr:
						fun = f.X
					case *ast.IndexListExpr:
						fun = f.X
					default:
						break unwrap
					}
				}

				if id, ok := fun.(*ast.Ident); ok {
					switch id.Name {
					case "headAt", "lineAt", "WindowBefore", "newLineReader", "eachReverseLine":
						sites[rel+":"+name+":offset-helper"]++
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return sites, tests, nil
}

// This is the inferred-generic inventory escape from the confirm review: the
// destination already exists, so the added call has no baseline-type syntax.
func TestBaselineInferredGenericNegativeControl(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "probe.go")
	before := `package probe
import "github.com/attention-span-ai/tego/pkg/spec/record"
func existing(raw []byte, b *record.Baseline) { }
`
	if err := os.WriteFile(path, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	old, _, err := baselineReaderSites(root)
	if err != nil {
		t.Fatal(err)
	}
	after := strings.Replace(before, "import ", "import \"encoding/json\"\nimport ", 1)
	after = strings.Replace(after, " { }", " { _ = decodeAgain(raw,b); _ = decodeUntyped(raw,b); _ = (decodeAgain[record.Baseline])(raw,b); _ = decodeForward(raw,b); _ = decodeForwardAny(raw,b) }", 1)
	after += `func decodeAgain[T any](raw []byte,dst *T) error {return json.Unmarshal(raw,dst)}
func decodeUntyped(raw []byte,dst any) error {return json.Unmarshal(raw,dst)}
func decodeForward[T any](raw []byte,dst *T) error {return decodeAgain(raw,dst)}
func decodeForwardAny(raw []byte,dst any) error {return decodeUntyped(raw,dst)}
`
	if err := os.WriteFile(path, []byte(after), 0600); err != nil {
		t.Fatal(err)
	}
	next, _, err := baselineReaderSites(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, site := range []string{"probe.go:decodeAgain:untyped-context", "probe.go:decodeAgain:json-decode", "probe.go:decodeUntyped:untyped-context", "probe.go:decodeUntyped:json-decode", "probe.go:decodeForward:untyped-context", "probe.go:decodeForwardAny:untyped-context", "probe.go:existing:evidence-call"} {
		if next[site] == 0 || old[site] != 0 {
			t.Errorf("unmodified inventory would miss %s: before=%d after=%d", site, old[site], next[site])
		}
	}
	if next["probe.go:existing:evidence-call"] != 5 {
		t.Error("inferred, parenthesized and forwarded calls were not all inventoried")
	}
}

func TestBaselineAliasFunctionValueNegativeControl(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "probe.go")
	before := `package probe
import "encoding/json"
import "io"
type opaque = any
type named interface{ Marker() }
type iface = named
type again = opaque
type external = io.Reader
type failure = error
var unpack = json.Unmarshal
var forwarding = unpack
`
	if err := os.WriteFile(path, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	old, _, err := baselineReaderSites(root)
	if err != nil {
		t.Fatal(err)
	}
	after := before + `
func missed(raw []byte, dst opaque) error { return unpack(raw,dst) }
func caller(raw []byte, dst again) error { return missed(raw,dst) }
func viaInterface(raw []byte, dst iface) error { return forwarding(raw,dst) }
func typed(raw []byte, dst *string) error { return forwarding(raw,dst) }
func viaExternal(raw []byte, dst external) error { return unpack(raw,dst) }
func viaError(raw []byte, dst failure) error { return unpack(raw,dst) }
`
	if err := os.WriteFile(path, []byte(after), 0600); err != nil {
		t.Fatal(err)
	}
	next, _, err := baselineReaderSites(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"missed", "caller", "viaInterface", "typed", "viaExternal", "viaError"} {
		site := "probe.go:" + name + ":evidence-call"
		if next[site] != 1 || old[site] != 0 {
			t.Errorf("unmodified inventory would miss %s: before=%d after=%d", site, old[site], next[site])
		}
	}
}

// A named decoding helper must seed function-value discovery even when its
// caller's destination has no baseline, generic or interface type syntax.
func TestBaselineNamedDecoderValueNegativeControl(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "probe.go")
	before := `package probe
import "encoding/json"
func decode(raw []byte, dst any) error { return json.Unmarshal(raw, dst) }
var unpack = decode
`
	if err := os.WriteFile(path, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	old, _, err := baselineReaderSites(root)
	if err != nil {
		t.Fatal(err)
	}
	after := before + `
func missed(raw []byte, dst map[string]json.RawMessage) error { return unpack(raw, &dst) }
`
	if err := os.WriteFile(path, []byte(after), 0600); err != nil {
		t.Fatal(err)
	}
	next, _, err := baselineReaderSites(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"untyped-context", "evidence-call"} {
		site := "probe.go:missed:" + kind
		if old[site] != 0 || next[site] != 1 {
			t.Errorf("unmodified inventory misses named decoder value %s: before=%d after=%d", site, old[site], next[site])
		}
	}
}

// updateReaderInventory is updateReaders' rewrite; every change is a "REGEN:" log line. A new site takes the route
// of the other rows of its function; failing that, in a tool or a test tree (code that is no product reader), the
// route of the other rows of its file or directory; in the product, none: a person names the route. The rows are
// written sorted by site, one per line. A site listed twice with one route (what a union merge of two edits leaves)
// keeps one row; listed with two routes, it keeps both, for a person to choose.
func updateReaderInventory(t *testing.T, root string, sites map[string]int) {
	t.Helper()
	data, err := os.ReadFile("baseline_readers.txt")
	if err != nil {
		t.Fatal(err)
	}
	text, err := rewriteReaderInventory(t, root, string(data), sites)
	if err != nil {
		t.Fatalf("the file is left as it is: %v", err)
	}
	if text != string(data) {
		if err := os.WriteFile("baseline_readers.txt", []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// rewriteReaderInventory is the file's new text for the sites the tree has now (see updateReaderInventory), or
// parseReaderRows' refusal of the file.
func rewriteReaderInventory(t *testing.T, root, data string, sites map[string]int) (string, error) {
	t.Helper()
	header, listed, err := parseReaderRows(data)
	if err != nil {
		return "", err
	}
	scope := func(site string) (function, file, dir string) {
		function = site[:strings.LastIndex(site, ":")+1] // "file:function:"
		file = strings.Split(site, ":")[0]
		return function, file, filepath.ToSlash(filepath.Dir(file))
	}
	toolTree := func(file string) bool {
		for _, prefix := range []string{"tools/", "scripts/", "test/", "examples/"} {
			if strings.HasPrefix(file, prefix) {
				return true
			}
		}
		return false
	}
	rows := map[string][]string{} // site to its count and its routes, one route per row the file holds
	for _, row := range listed {
		site, route := row.site, row.route
		have, dup := rows[site]
		switch {
		case !dup:
			rows[site] = []string{strconv.Itoa(row.count), route}
		case slices.Contains(have[1:], route):
			t.Logf("REGEN: reader row listed twice, one dropped: %s", site) // what a union merge leaves of two edits
		default:
			// Two branches named different routes for one site. The route is a reviewed claim, so regen does not
			// choose: both rows stay and TestBaselineReaderInventory fails on the doubled site until a person does.
			rows[site] = append(have, route)
		}
	}
	byFunction, byFile, byDir := map[string]string{}, map[string]string{}, map[string]string{}
	for _, site := range slices.Sorted(maps.Keys(rows)) {
		routes := rows[site][1:]
		found, ok := sites[site]
		if !ok {
			if readerRowStale(root, site) {
				t.Logf("REGEN: reader row removed: %s", site)
				delete(rows, site)
				continue
			}
		} else if n, _ := strconv.Atoi(rows[site][0]); n != found {
			t.Logf("REGEN: reader count %d -> %d: %s", n, found, site)
			rows[site][0] = strconv.Itoa(found)
		}
		if len(routes) > 1 {
			slices.Sort(routes)
			t.Logf("REGEN: NEEDS A PERSON: reader site listed with %d different routes, both rows kept: %s (%s)",
				len(routes), site, strings.Join(routes, ", "))
			continue // a route in question is no route for a new site beside it
		}
		function, file, dir := scope(site)
		byFunction[function], byFile[file], byDir[dir] = routes[0], routes[0], routes[0]
	}
	for _, site := range slices.Sorted(maps.Keys(sites)) {
		if _, have := rows[site]; have {
			continue
		}
		function, file, dir := scope(site)
		route, ok := byFunction[function]
		how := "its function's other rows"
		if !ok && toolTree(file) {
			route, ok = byFile[file]
			how = "its file's other rows"
			if !ok {
				route, ok = byDir[dir]
				how = "its directory's other rows"
			}
		}
		if !ok {
			t.Logf("REGEN: NEEDS A PERSON: reader site with no row for its function, so no route to name: %s (%d)", site, sites[site])
			continue
		}
		t.Logf("REGEN: reader row added with the route of %s: %s (%d)", how, site, sites[site])
		rows[site] = []string{strconv.Itoa(sites[site]), route}
	}
	// The rows are written sorted by site, so a row's place does not depend on which rows its neighbours are.
	final := header
	for _, site := range slices.Sorted(maps.Keys(rows)) {
		for _, route := range rows[site][1:] {
			final = append(final, site+"\t"+rows[site][0]+"\t"+route)
		}
	}
	return strings.Join(final, "\n") + "\n", nil
}

// A damaged row stops the check and the rewrite with its line number: neither passes over it, and the rewrite, which
// scripts/regen.sh runs, writes nothing.
func TestADamagedReaderRowIsRefusedWithItsLine(t *testing.T) {
	const good = "a.go:f:evidence-call\t1\tr_test.go:TestA\n"
	sites := map[string]int{"a.go:f:evidence-call": 1, "b.go:g:evidence-call": 2}
	for _, row := range []struct{ name, line string }{
		{"no tab before the count", "b.go:g:evidence-call 2\tr_test.go:TestB"},
		{"no tab before the route", "b.go:g:evidence-call\t2 r_test.go:TestB"},
		{"no tab at all", "b.go:g:evidence-call 2 r_test.go:TestB"},
		{"a tab too many", "b.go:g:evidence-call\t2\tr_test.go:TestB\tx"},
		{"an empty route", "b.go:g:evidence-call\t2\t"},
		{"a count that is no number", "b.go:g:evidence-call\ttwo\tr_test.go:TestB"},
		{"a count of none", "b.go:g:evidence-call\t0\tr_test.go:TestB"},
		{"a conflict marker", "<<<<<<< HEAD"},
	} {
		t.Run(row.name, func(t *testing.T) {
			text, err := rewriteReaderInventory(t, t.TempDir(), "# header\n"+good+"\n"+row.line+"\n"+row.line+"\n", sites)
			if err == nil {
				t.Fatalf("the rewrite took the row; it wrote\n%s", text)
			}
			for _, at := range []string{"baseline_readers.txt:4: ", "baseline_readers.txt:5: "} {
				if !strings.Contains(err.Error(), at) {
					t.Errorf("the refusal does not name %s\n%v", at, err)
				}
			}
			if strings.Contains(err.Error(), "txt:2:") || strings.Contains(err.Error(), "txt:3:") {
				t.Errorf("the refusal names a good row or a blank line:\n%v", err)
			}
		})
	}
}

// The reader baseline is rewritten as a person merging two branches needs it: rows sorted by site wherever they
// stood, a site listed twice with one route (what a union merge of two edits leaves) once, a count brought to the
// tree's, a row whose site is gone dropped (kept in the public export when its file is not there), and a new site
// given the route of its function's rows, or left for a person when the function has none. A site listed with two
// different routes keeps both rows, so the check stays red until a person chooses the route.
func TestReaderInventoryRewriteSortsAndSettlesAMerge(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "kept.go"), []byte("package x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	data := "# header\n" +
		"b.go:f:evidence-call\t2\tr_test.go:TestB\n" +
		"a.go:g:evidence-call\t1\tr_test.go:TestA\n" +
		"a.go:g:evidence-call\t4\tr_test.go:TestA\n" +
		"d.go:m:evidence-call\t1\tr_test.go:TestOther\n" +
		"d.go:m:evidence-call\t2\tr_test.go:TestD\n" +
		"gone.go:h:evidence-call\t1\tr_test.go:TestA\n" +
		"kept.go:k:evidence-call\t1\tr_test.go:TestK\n"
	sites := map[string]int{
		"a.go:g:evidence-call":   3,
		"a.go:g:untyped-context": 1,
		"b.go:f:evidence-call":   2,
		"c.go:new:evidence-call": 1,
		"d.go:m:evidence-call":   5,
		"d.go:m:untyped-context": 1,
	}
	got, err := rewriteReaderInventory(t, root, data, sites)
	if err != nil {
		t.Fatal(err)
	}
	want := "# header\n" +
		"a.go:g:evidence-call\t3\tr_test.go:TestA\n" +
		"a.go:g:untyped-context\t1\tr_test.go:TestA\n" +
		"b.go:f:evidence-call\t2\tr_test.go:TestB\n" +
		"d.go:m:evidence-call\t5\tr_test.go:TestD\n" +
		"d.go:m:evidence-call\t5\tr_test.go:TestOther\n" +
		"gone.go:h:evidence-call\t1\tr_test.go:TestA\n"
	if got != want {
		t.Errorf("rewrite is\n%s\nwant\n%s", got, want)
	}
	if again, err := rewriteReaderInventory(t, root, got, sites); err != nil || again != got {
		t.Errorf("a second rewrite moved the file: %v\n%s", err, again)
	}
}

// A union merge brings back the rows of a file one branch renamed. In the private tree the check fails on such a row
// and the rewrite drops it; in the public export, which has no tools/oss/manifest.txt, the row may be a private
// file's and both leave it alone. A row whose file is there without the site is stale in both.
func TestReaderRowOfAnAbsentFileIsStaleInThePrivateTree(t *testing.T) {
	const absent, siteGone = "old.go:f:evidence-call", "new.go:gone:evidence-call"
	sites := map[string]int{"new.go:f:evidence-call": 1}
	const current = "new.go:f:evidence-call\t1\tr_test.go:TestA\n"
	const data = current + siteGone + "\t1\tr_test.go:TestA\n" + absent + "\t1\tr_test.go:TestA\n"
	for _, tree := range []struct {
		name        string
		files       []string
		absentStale bool
		rewritten   string
	}{
		{"private", []string{"new.go", "tools/oss/manifest.txt"}, true, current},
		{"public", []string{"new.go"}, false, current + absent + "\t1\tr_test.go:TestA\n"},
	} {
		t.Run(tree.name, func(t *testing.T) {
			root := t.TempDir()
			for _, name := range tree.files {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("x\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if got := readerRowStale(root, absent); got != tree.absentStale {
				t.Errorf("a row whose file is absent: stale %v, want %v", got, tree.absentStale)
			}
			if !readerRowStale(root, siteGone) {
				t.Error("a row whose file is there and whose site is gone is not stale")
			}
			if got, err := rewriteReaderInventory(t, root, data, sites); err != nil || got != tree.rewritten {
				t.Errorf("rewrite is (%v)\n%s\nwant\n%s", err, got, tree.rewritten)
			}
		})
	}
}
