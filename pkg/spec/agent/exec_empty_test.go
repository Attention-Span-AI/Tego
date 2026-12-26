// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// execPairGolden is the mode and the contract_hash of every combination of execShapes in a contract and its two
// profiles that holds no empty exec: section, as they were before ADR 0203.
const execPairGolden = "testdata/exec-extends-hashes.golden"

// execShapes are the exec: sections a file may hold: one key each, and none.
var execShapes = []struct{ name, text string }{
	{"none", ""},
	{"empty", "exec: {}\n"},
	{"allow-empty", "exec: {allow: []}\n"},
	{"allow", "exec: {allow: [ls]}\n"},
	{"deny", "exec: {deny: [git push]}\n"},
	{"ask", "exec: {ask: [npm install]}\n"},
	{"assurance", "exec: {assurance: kernel}\n"},
}

// loadExecChain loads a contract with the section top over the two profiles first and second. nested makes second a
// profile of first instead of a second parent.
func loadExecChain(t *testing.T, top, first, second string, nested bool) (*Contract, []Diagnostic) {
	t.Helper()
	dir := t.TempDir()
	extends := "extends: [first, second]\n"
	if nested {
		extends, first = "extends: first\n", "extends: second\n"+first
	}
	for name, body := range map[string]string{"first.yaml": first, "second.yaml": second} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("version: 0\n"+body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c, ds, err := LoadBytes("top.yaml", []byte("version: 0\nname: m\ncommand: [true]\n"+extends+top), dirSource{root: dir})
	if err != nil {
		t.Fatalf("top %q first %q second %q: %v\n%s", top, first, second, err, render(ds))
	}
	return c, ds
}

// TestExecEmptySectionAcrossExtends is ADR 0203 over every combination of execShapes in the contract and two profiles,
// as two parents and as a profile of a profile. A chain with an empty section means, to the byte of its canonical text
// and its hash, what it means with `allow: []` written in its place, and its mode names a file that wrote the section
// or an allow key. Every chain without one keeps the hash the golden recorded before.
func TestExecEmptySectionAcrossExtends(t *testing.T) {
	t.Parallel()
	const emptyShape = "exec: {}\n"
	allowEmpty := func(s string) string { return strings.ReplaceAll(s, emptyShape, "exec: {allow: []}\n") }
	var golden strings.Builder
	for _, nested := range []bool{false, true} {
		for _, top := range execShapes {
			for _, first := range execShapes {
				for _, second := range execShapes {
					name := fmt.Sprintf("%s/%s/%s nested=%v", top.name, first.name, second.name, nested)
					c, _ := loadExecChain(t, top.text, first.text, second.text, nested)
					text, err := c.Canonical()
					if err != nil {
						t.Fatal(err)
					}
					sum, err := c.Hash()
					if err != nil {
						t.Fatal(err)
					}
					if !strings.Contains(top.text+first.text+second.text, emptyShape) {
						fmt.Fprintf(&golden, "%s: %s %s\n", name, execMode(c), hex.EncodeToString(sum[:8]))
						continue
					}
					if execMode(c) != "restricted" {
						t.Errorf("%s: %s, want restricted", name, execMode(c))
					}
					written, _ := loadExecChain(t, allowEmpty(top.text), allowEmpty(first.text), allowEmpty(second.text), nested)
					want, err := written.Canonical()
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(text, want) {
						t.Errorf("%s: canonical\n%s\nwant, as with allow: [] in its place,\n%s", name, text, want)
					}
					if wantSum, _ := written.Hash(); sum != wantSum {
						t.Errorf("%s: hashes unlike allow: [] in its place", name)
					}
					alone := *c
					alone.Extends = nil // the merged values without the profiles
					if text, err = alone.Canonical(); err != nil {
						t.Fatal(err)
					}
					back, ds, err := LoadBytes("contract.yaml", text, nil)
					if err != nil {
						t.Fatalf("%s: canonical does not load back: %v\n%s", name, err, render(ds))
					}
					if execMode(back) != "restricted" {
						t.Errorf("%s: %s after a reload of\n%s", name, execMode(back), text)
					}
					shapeOf := map[string]string{"top.yaml": top.text, "first.yaml": first.text, "second.yaml": second.text}
					file, _ := c.ExecModeSource()
					if s := shapeOf[filepath.Base(file)]; s != emptyShape && !strings.Contains(s, "allow") {
						t.Errorf("%s: the mode's source is %s, which holds %q", name, filepath.Base(file), s)
					}
				}
			}
		}
	}
	if *updateHashes {
		if err := os.WriteFile(execPairGolden, []byte(golden.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(execPairGolden)
	if err != nil {
		t.Fatal(err)
	}
	if golden.String() != string(want) {
		t.Errorf("a chain without an empty exec: section changed its mode or its hash:\n%s", firstDiffLine(string(want), golden.String()))
	}
}

// firstDiffLine is the first line in which two texts differ.
func firstDiffLine(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := range max(len(w), len(g)) {
		var a, b string
		if i < len(w) {
			a = w[i]
		}
		if i < len(g) {
			b = g[i]
		}
		if a != b {
			return "want " + a + "\n got " + b
		}
	}
	return "the same"
}

// TestExecOtherKeysBesideADenyList is ADR 0203 (4): a section that holds only other keys stays without effect on the
// images, and Load says so once, at that section's line, naming the file of the deny-list. Not where the merged section
// restricts images, nor where one file holds both.
func TestExecOtherKeysBesideADenyList(t *testing.T) {
	const words = "this section alone would refuse every program"
	cases := []struct {
		name, top, first, second string
		at, names                string // "" for no warning
	}{
		{"contract over a deny-list", "exec: {assurance: kernel}\n", "exec: {deny: [git push]}\n", "", "top.yaml:5", "first.yaml"},
		{"profile under a deny-list", "exec: {deny: [git push]}\n", "exec: {anonymous: true}\n", "", "first.yaml:2", "top.yaml"},
		{"between two parents", "", "exec: {ask: [npm install]}\n", "exec: {anonymous: false}\n", "second.yaml:2", "first.yaml"},
		{"one file with both", "exec: {deny: [git push], assurance: kernel}\n", "", "", "", ""},
		{"an empty section keeps it restricted", "exec: {assurance: kernel}\n", "exec: {deny: [git push]}\n", "exec: {}\n", "", ""},
		{"an allow key keeps it restricted", "exec: {assurance: kernel}\n", "exec: {deny: [git push]}\n", "exec: {allow: [ls]}\n", "", ""},
		{"no deny-list", "exec: {assurance: kernel}\n", "exec: {anonymous: true}\n", "", "", ""},
	}
	for _, tc := range cases {
		c, ds := loadExecChain(t, tc.top, tc.first, tc.second, false)
		var got []Diagnostic
		for _, d := range ds {
			if strings.Contains(d.Message, words) {
				got = append(got, d)
			}
		}
		if tc.at == "" {
			if len(got) != 0 {
				t.Errorf("%s: warned:\n%s", tc.name, render(got))
			}
			continue
		}
		if execMode(c) != "deny-list" {
			t.Errorf("%s: %s, want deny-list", tc.name, execMode(c))
		}
		if len(got) != 1 {
			t.Errorf("%s: %d warnings, want 1:\n%s", tc.name, len(got), render(ds))
			continue
		}
		d := got[0]
		if at := fmt.Sprintf("%s:%d", filepath.Base(d.File), d.Line); at != tc.at || d.IsError() || !strings.Contains(d.Message, tc.names) || !strings.Contains(d.Fix, "allow: []") {
			t.Errorf("%s: at %s, want a warning at %s that names %s:\n%s", tc.name, at, tc.at, tc.names, render(got))
		}
	}
}

// TestExecEmptySectionRefusesAtEveryTier: a plain program that no file allows is refused at every enforcing tier when
// one file of the chain wrote `exec: {}` and another a deny or an ask list, whichever is on top.
func TestExecEmptySectionRefusesAtEveryTier(t *testing.T) {
	const closed, deny, ask = "exec: {}\n", "exec: {deny: [git push]}\n", "exec: {ask: [npm install]}\n"
	for _, chain := range [][3]string{{closed, deny, ""}, {deny, closed, ""}, {"", closed, deny}, {closed, ask, ""}, {ask, "", closed}} {
		f := newFixture(t)
		c, _ := loadExecChain(t, chain[0], chain[1], chain[2], false)
		c.Command = []string{"python"}
		rt, _ := f.compile(c)
		for _, tier := range enforcingTiers() {
			got := rt.Evaluate(Action{Kind: ActionExec, Path: "/usr/bin/env"}, tier)
			if got.Verdict != VerdictRefused {
				t.Errorf("%q tier %s: exec of a program no file allows = %+v, want refused", chain, tier, got)
			}
		}
	}
}
