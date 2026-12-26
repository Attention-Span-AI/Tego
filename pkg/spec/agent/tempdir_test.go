// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"bytes"
	"strings"
	"testing"
)

// TestTempDirInWrite: the one folder a run makes for env.set.TMPDIR is the one strictly inside a write entry the
// contract declared, in the deepest such entry, by the entry's name or by what it resolves to. A relative TMPDIR is
// read from the folder the run starts in. Every other TMPDIR is left alone: the entry itself, a path outside every
// entry or one that only starts like an entry, a relative value with no folder to read it from, an entry the product
// added, and a folder another fs rule covers inside the entry.
func TestTempDirInWrite(t *testing.T) {
	write := func(path string) FSRule {
		return FSRule{Path: path, Resolved: path, Kind: FSWrite, Access: AccessWriteSet}
	}
	for _, tc := range []struct {
		name   string
		tmpdir string
		cwd    string
		fs     []FSRule
		deny   []FSRule
		entry  string // the entry's Path, "" for no folder to make
		rel    string
	}{
		{name: "inside the entry", tmpdir: "/p/state/tmp", fs: []FSRule{write("/p/state")}, entry: "/p/state", rel: "tmp"},
		{name: "two folders down", tmpdir: "/p/state/a/tmp", fs: []FSRule{write("/p/state")}, entry: "/p/state", rel: "a/tmp"},
		{name: "not clean", tmpdir: "/p/state//tmp/", fs: []FSRule{write("/p/state")}, entry: "/p/state", rel: "tmp"},
		{name: "the deepest entry", tmpdir: "/p/state/in/tmp", fs: []FSRule{write("/p"), write("/p/state/in"), write("/p/state")}, entry: "/p/state/in", rel: "tmp"},
		{name: "by what the entry resolves to", tmpdir: "/data/state/tmp",
			fs: []FSRule{{Path: "/p/state", Resolved: "/data/state", Kind: FSWrite}}, entry: "/p/state", rel: "tmp"},
		{name: "by the entry's name when it resolves elsewhere", tmpdir: "/p/state/tmp",
			fs: []FSRule{{Path: "/p/state", Resolved: "/data/state", Kind: FSWrite}}, entry: "/p/state", rel: "tmp"},
		{name: "relative, from the folder the run starts in", tmpdir: "state/tmp", cwd: "/p", fs: []FSRule{write("/p/state")}, entry: "/p/state", rel: "tmp"},
		{name: "relative with a dot", tmpdir: "./state/a/tmp", cwd: "/p", fs: []FSRule{write("/p/state")}, entry: "/p/state", rel: "a/tmp"},
		{name: "relative, out of the start folder", tmpdir: "../q/state/tmp", cwd: "/p/w", fs: []FSRule{write("/p/q/state")}, entry: "/p/q/state", rel: "tmp"},
		{name: "relative, outside every entry", tmpdir: "work/tmp", cwd: "/p", fs: []FSRule{write("/p/state")}},
		{name: "the entry itself", tmpdir: "/p/state", fs: []FSRule{write("/p/state")}},
		{name: "beside the entry", tmpdir: "/p/other/tmp", fs: []FSRule{write("/p/state")}},
		{name: "a name that starts like the entry", tmpdir: "/p/state-tmp", fs: []FSRule{write("/p/state")}},
		{name: "a relative value with no start folder", tmpdir: "state/tmp", fs: []FSRule{write("/p/state")}},
		{name: "a relative value with a relative start folder", tmpdir: "state/tmp", cwd: "p", fs: []FSRule{write("/p/state")}},
		{name: "no TMPDIR", cwd: "/p", fs: []FSRule{write("/p/state")}},
		{name: "a fence entry", tmpdir: "/p/fence/tmp", fs: []FSRule{{Path: "/p/fence", Resolved: "/p/fence", Kind: FSWrite, Fence: true}}},
		{name: "a deny_read declared through another link", tmpdir: "/p/state/tmp",
			fs: []FSRule{write("/p/state"), {Path: "/q/secret", Resolved: "/p/state/tmp", Kind: FSDenyRead}}},
		{name: "only a read rule", tmpdir: "/p/state/tmp", fs: []FSRule{{Path: "/p/state", Kind: FSWatch}}},
		{name: "a standard device row", tmpdir: "/dev/null/tmp", fs: []FSRule{{Path: "/dev/null", Kind: FSWrite, StdDevice: true}}},
		{name: "the run's own temporary folder", tmpdir: "/p/.tego/tmp/x", fs: []FSRule{{Path: "/p/.tego/tmp", Kind: FSWrite, ProjectTemp: "/p"}}},
		{name: "a runtime grant", tmpdir: "/p/codex/tmp", fs: []FSRule{{Path: "/p/codex", Kind: FSWrite, Runtime: "codex-home"}}},
		{name: "a deny_read at the folder", tmpdir: "/p/state/tmp", fs: []FSRule{write("/p/state"), {Path: "/p/state/tmp", Kind: FSDenyRead}}},
		{name: "a deny_read above the folder", tmpdir: "/p/state/secret/tmp", fs: []FSRule{write("/p/state"), {Path: "/p/state/secret", Kind: FSDenyRead}}},
		{name: "a deny_write above the folder", tmpdir: "/p/state/.git/hooks/tmp", fs: []FSRule{write("/p/state")},
			deny: []FSRule{{Path: "/p/state/.git/hooks", Kind: FSDenyWrite}}},
		{name: "a deny_read beside the folder", tmpdir: "/p/state/tmp", fs: []FSRule{write("/p/state"), {Path: "/p/state/secret", Kind: FSDenyRead}},
			entry: "/p/state", rel: "tmp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &RuleTable{FS: tc.fs, DenyWrite: tc.deny, Set: map[string]string{}, Cwd: tc.cwd}
			if tc.tmpdir != "" {
				rt.Set["TMPDIR"] = tc.tmpdir
			}
			got, ok := rt.TempDirInWrite()
			if ok != (tc.entry != "") || got.Entry.Path != tc.entry || got.Rel != tc.rel {
				t.Errorf("TMPDIR %q: entry %q rel %q (%v), want entry %q rel %q", tc.tmpdir, got.Entry.Path, got.Rel, ok, tc.entry, tc.rel)
			}
		})
	}
	if _, ok := (*RuleTable)(nil).TempDirInWrite(); ok {
		t.Error("a nil table has a folder to make")
	}
}

// TestTempDirInWriteAsksEveryRuleInBothSpellings: a write entry reached through a link has two names, the one declared
// and the one its links resolve to, and so has every folder inside it. A rule at TMPDIR's folder or between the folder
// and the entry leaves the folder alone whichever of the two names the rule and TMPDIR are written with, for each kind
// of rule: deny_read, watch and implicit rows, a write row the product added, a deny_write, an ask scope and an ask
// scope's deny_write. The same rule beside the folder leaves it to be made.
func TestTempDirInWriteAsksEveryRuleInBothSpellings(t *testing.T) {
	entry := FSRule{Path: "/p/state", Resolved: "/data/state", Kind: FSWrite, Access: AccessWriteSet}
	row := func(kind FSKind, at string) FSRule { return FSRule{Path: at, Resolved: at, Kind: kind} }
	kinds := []struct {
		name string
		put  func(rt *RuleTable, at string)
	}{
		{"deny_read", func(rt *RuleTable, at string) { rt.FS = append(rt.FS, row(FSDenyRead, at)) }},
		{"watch", func(rt *RuleTable, at string) { rt.FS = append(rt.FS, row(FSWatch, at)) }},
		{"implicit", func(rt *RuleTable, at string) { rt.FS = append(rt.FS, row(FSImplicit, at)) }},
		{"fence write", func(rt *RuleTable, at string) {
			r := row(FSWrite, at)
			r.Fence = true
			rt.FS = append(rt.FS, r)
		}},
		{"deny_write", func(rt *RuleTable, at string) { rt.DenyWrite = append(rt.DenyWrite, row(FSDenyWrite, at)) }},
		{"ask", func(rt *RuleTable, at string) { rt.FSAsk = append(rt.FSAsk, row(FSAsk, at)) }},
		{"ask deny_write", func(rt *RuleTable, at string) { rt.AskDenyWrite = append(rt.AskDenyWrite, row(FSDenyWrite, at)) }},
	}
	spellings := []struct{ name, base string }{{"declared", entry.Path}, {"resolved", entry.Resolved}}
	places := []struct {
		name, rel string
		made      bool
	}{{"at the folder", "sub/tmp", false}, {"above the folder", "sub", false}, {"beside the folder", "other", true}}
	for _, k := range kinds {
		for _, tmp := range spellings {
			for _, at := range spellings {
				for _, place := range places {
					rt := &RuleTable{FS: []FSRule{entry}, Set: map[string]string{"TMPDIR": tmp.base + "/sub/tmp"}}
					k.put(rt, at.base+"/"+place.rel)
					got, ok := rt.TempDirInWrite()
					if ok != place.made || ok && (got.Entry.Path != entry.Path || got.Rel != "sub/tmp") {
						t.Errorf("the %s row %s, written by the %s name, TMPDIR by the %s name: entry %q rel %q (%v), want a folder made %v",
							k.name, place.name, at.name, tmp.name, got.Entry.Path, got.Rel, ok, place.made)
					}
				}
			}
		}
	}
}

// TestRuleTableSaysWhichTempDirTheRunMakes: compile's table marks a missing write entry, which the run makes. The
// folder the run makes for env.set.TMPDIR is said too, under the environment, for an absolute TMPDIR and for a
// relative one read from the folder the run starts in; a table with none prints no such line.
func TestRuleTableSaysWhichTempDirTheRunMakes(t *testing.T) {
	print := func(tmpdir string) string {
		var b bytes.Buffer
		rt := &RuleTable{Contract: &Contract{}, FS: []FSRule{{Path: "/p/state", Resolved: "/p/state", Kind: FSWrite, Missing: true}},
			Set: map[string]string{"TMPDIR": tmpdir}, Cwd: "/p"}
		if err := PrintRuleTable(&b, rt); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	const want = "\ntmpdir    env.set.TMPDIR is inside write entry /p/state: created by run when missing (that folder only, mode 0700)\n"
	for _, tmpdir := range []string{"/p/state/tmp", "state/tmp"} {
		got := print(tmpdir)
		if !strings.Contains(got, want) {
			t.Errorf("TMPDIR %s: the table does not say the run makes TMPDIR's folder:\n%s", tmpdir, got)
		}
		// The dashboard shows this table with every env.set value hidden, which it does by rewriting the env line's set=
		// field: the value must be on that line and on no other.
		for l := range strings.SplitSeq(got, "\n") {
			if strings.Contains(l, tmpdir) && !strings.HasPrefix(l, "env ") {
				t.Errorf("a line other than the env line carries an env.set value: %q", l)
			}
		}
	}
	for _, tmpdir := range []string{"/tmp", "work/tmp"} {
		if got := print(tmpdir); strings.Contains(got, "\ntmpdir ") {
			t.Errorf("TMPDIR %s, outside every write entry, is said to be made:\n%s", tmpdir, got)
		}
	}
}
