// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
)

// A file whose name ends in .example, .sample, .template or .dist after `.env.<name>` is a template by convention:
// it is committed with the project and holds the names of the settings, not their values. ADR 0043's amendment of
// 2026-12-25 leaves it out of the built-in list; every other `.env.<x>` stays in it.
func TestEnvTemplateNames(t *testing.T) {
	for name, template := range map[string]bool{
		".env.example":         true,
		".env.sample":          true,
		".env.template":        true,
		".env.dist":            true,
		".env.lambda.example":  true,
		".env.lambda.sample":   true,
		".env.prod.template":   true,
		".env.a.b.dist":        true,
		".env.local.example":   true,
		".env":                 false,
		".env.local":           false,
		".env.example.local":   false, // the ending decides, not a part in the middle
		".env.dist~":           false,
		".env..example":        false, // no <name> between the dots
		".env.lambda.examples": false,
		".env.lambdaexample":   false,
		".env.lambda.EXAMPLE":  false,
		".env.Lambda.example":  false, // the kernel excepts a name only as spelled in lower case
	} {
		if got := !isEnvFile(name); got != template {
			t.Errorf("%q: left out of the built-in list %v, want %v", name, got, template)
		}
		if got := IsBuiltInEnvName(name); got == template {
			t.Errorf("IsBuiltInEnvName(%q) = %v", name, got)
		}
	}
}

// The compiled table: a template found by the scan gets no deny row and is excepted by the built-in name entry, so
// the root tiers, which refuse by name, and held reads let it through too. A folder with a template's name is still
// searched, and a template's name made after the start stays refused by name.
func TestCompiledTableLeavesOutEnvTemplates(t *testing.T) {
	f := newFixture(t)
	refused := []string{".env", ".env.local", ".env.example.local", ".env.dist~", ".env..example",
		".env.lambda.examples", ".env.Lambda.example", "cfg/.env.example/.env", ".env.ci.example/.env.local"}
	templates := []string{".env.lambda.example", ".env.lambda.sample", "sub/.env.db.template", ".env.web.dist"}
	for _, n := range append(slices.Clone(refused), templates...) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(f.project, n)), 0o755); err != nil {
			t.Fatal(err)
		}
		f.file(filepath.Join(f.project, n), "A=1", 0o600)
	}
	rt, ds := f.compile(f.load("version: 0\nname: a\ncommand: [python]\nfs:\n  reads: held\n  write: [\"out/\"]\n"))
	for _, n := range refused {
		if findFS(rt, FSDenyRead, filepath.Join(f.project, n)) == nil {
			t.Errorf("%s has no deny row\n%s", n, render(ds))
		}
	}
	for _, n := range templates {
		if findFS(rt, FSDenyRead, filepath.Join(f.project, n)) != nil {
			t.Errorf("%s has a deny row", n)
		}
	}
	if rt.Reads.Names == nil {
		t.Fatal("no held-read names")
	}
	for label, entries := range map[string][]NameDenyRule{"name entries": rt.NameDeny, "held reads": rt.Reads.Names} {
		matched := func(name string) bool {
			return slices.ContainsFunc(entries, func(e NameDenyRule) bool { return e.BuiltIn && e.Matches(name) })
		}
		for _, n := range templates {
			if matched(filepath.Base(n)) {
				t.Errorf("%s: %s is still covered by name", label, n)
			}
		}
		// A template the start did not find, and a folder's name, stay covered: the name entry excepts exact names.
		for _, n := range []string{".env.later.example", ".env.ci.example", ".env.local"} {
			if !matched(n) {
				t.Errorf("%s: %s is not covered by name", label, n)
			}
		}
	}
}

// Templates cannot take the built-in entries' room: past envTemplatesMax the rest stay covered by name, and a
// contract whose write entries leave no room for any keeps the built-in entries whole.
func TestEnvTemplatesCannotCrowdOutTheNameEntries(t *testing.T) {
	f := newFixture(t)
	for i := range envTemplatesMax + 5 {
		f.file(filepath.Join(f.project, ".env.t"+strconv.Itoa(i)+".example"), "A=", 0o600)
	}
	rt, _ := f.compile(f.load("version: 0\nname: a\ncommand: [python]\n"))
	builtIn := func(rt *RuleTable) (except int, entries int) {
		for _, e := range rt.NameDeny {
			if e.BuiltIn {
				entries++
				except += len(e.Except)
			}
		}
		return except, entries
	}
	if except, entries := builtIn(rt); entries != 2 || except != len(builtInEnvExcept)+envTemplatesMax {
		t.Errorf("built-in entries %d with %d exceptions, want 2 with %d", entries, except, len(builtInEnvExcept)+envTemplatesMax)
	}
	// 55 written .env files need 55 exemption rows beside the built-in pair's six: the templates' rows do not fit.
	writes := `"out/"`
	for i := range 55 {
		n := ".env.w" + strconv.Itoa(i)
		f.file(filepath.Join(f.project, n), "A=1", 0o600)
		writes += `, "` + n + `"`
	}
	rt, ds := f.compile(f.load("version: 0\nname: a\ncommand: [python]\nfs:\n  write: [" + writes + "]\n"))
	if except, entries := builtIn(rt); entries != 2 || except != len(builtInEnvExcept) || len(rt.NameLeftOut) != 0 {
		t.Errorf("built-in entries %d with %d exceptions, left out %v\n%s", entries, except, rt.NameLeftOut, render(ds))
	}
}
