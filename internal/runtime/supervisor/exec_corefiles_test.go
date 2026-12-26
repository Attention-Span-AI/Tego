// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"errors"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/execpin"
	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch/rows"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// productCoreFile is the recogniser the product runs with, kept before init stands another in.
var productCoreFile = coreFile

// The loop's tests name host paths (/usr/bin/ls) in tables no compile made, and their kernel is a fake, so the host's own
// files say nothing of them: on a machine whose /usr/bin/ls is the Rust core tools (Ubuntu 25.10 and later), or whose
// /usr/bin/env is GNU's single binary (NixOS), the real recogniser would refuse such a table as one compiled with another
// file. No file is a core tools file here unless a test stands one in.
func init() {
	coreFile = func(string) (string, execmatch.ID, bool) { return "", execmatch.ID{}, false }
}

// coreTable is an allow-list table whose only command rule is a GNU coreutils file constrained to the tools names
// lists, ls when it lists none (ADR 0174 D18).
func coreTable(id execmatch.ID, names ...string) *agent.RuleTable {
	if len(names) == 0 {
		names = []string{"ls"}
	}
	return &agent.RuleTable{
		Contract:  &agent.Contract{Exec: &agent.ExecSection{Allow: names}},
		CoreFiles: []agent.CoreFile{{ID: id, Path: "/nix/store/x-coreutils/bin/coreutils", Names: names}},
		ExecCommands: &agent.ExecCommands{Index: execmatch.NewIndex(rows.Builtin(), nil,
			execmatch.IndexOptions{Applets: map[execmatch.ID][]string{id: names}})},
	}
}

// TestConstrainedCoreFileDecidesEveryExec is condition 2 of ADR 0174 D18's review, as the supervisor reads it: a table
// whose only command rule is a constrained GNU file has command rules, so no exec is handed to the kernel undecided.
func TestConstrainedCoreFileDecidesEveryExec(t *testing.T) {
	c := compile(&Policy{Rules: coreTable(execmatch.ID{Dev: 1, Ino: 2})})
	if c.cmds == nil {
		t.Fatal("the table's command rules were dropped: every exec would be handed to the kernel undecided")
	}
}

// TestHeldCoreFileMustBeTheCompiledOne is condition 6 of the review: a run whose exec grant holds GNU's coreutils file
// is refused unless that file is the one compile constrained (or granted whole); any other file is not read. The Rust
// core tools are held the same way (ADR 0174 D23): a package update between the compile and the start gives the entry
// another file, which the table does not hold to any name.
func TestHeldCoreFileMustBeTheCompiledOne(t *testing.T) {
	compiledID := execmatch.ID{Dev: 1, Ino: 2}
	prev := coreFile
	t.Cleanup(func() { coreFile = prev })
	for name, tc := range map[string]struct {
		held     fileID
		isCore   bool
		coreID   execmatch.ID
		deny     bool
		refusing bool
	}{
		"the compiled file":                  {held: fileID{1, 2}, isCore: true, coreID: compiledID},
		"another core file":                  {held: fileID{1, 9}, isCore: true, coreID: execmatch.ID{Dev: 1, Ino: 9}, refusing: true},
		"the path now leads to another file": {held: fileID{1, 2}, isCore: true, coreID: execmatch.ID{Dev: 1, Ino: 9}, refusing: true},
		"no core file":                       {held: fileID{1, 9}},
		"a deny-list holds no grant":         {held: fileID{1, 9}, isCore: true, coreID: execmatch.ID{Dev: 1, Ino: 9}, deny: true},
	} {
		for _, kind := range []string{"", agent.CoreKindRust} {
			coreFile = func(string) (string, execmatch.ID, bool) { return kind, tc.coreID, tc.isCore }
			rt := coreTable(compiledID)
			if kind == agent.CoreKindRust {
				rt = rustCoreTable(compiledID)
			}
			if tc.deny {
				rt.Contract = &agent.Contract{Exec: &agent.ExecSection{Deny: []string{"rm"}}}
			}
			c := compile(&Policy{Rules: rt})
			c.execIDs = map[fileID][]execFile{tc.held: {{path: "/nix/store/x-coreutils/bin/coreutils", name: "exec[ls]", value: "/run/current-system/sw/bin/ls"}}}
			err := heldCoreFiles(c)
			if (err != nil) != tc.refusing || err != nil && !errors.Is(err, ErrPolicy) {
				t.Errorf("%s (kind %q): %v, want refused %v", name, kind, err, tc.refusing)
			}
			if words := coreKindWords(kind); err != nil && !strings.Contains(err.Error(), words+" as one program file") {
				t.Errorf("%s (kind %q): %v does not name %s", name, kind, err, words)
			}
		}
	}
}

// rustCoreTable is coreTable for the Rust core tools (ADR 0174 D23): an allow-list table whose only command rule is that
// file held to the tools names lists, ls when it lists none, linked as Ubuntu links it.
func rustCoreTable(id execmatch.ID, names ...string) *agent.RuleTable {
	if len(names) == 0 {
		names = []string{"ls"}
	}
	files := map[execmatch.ID]execmatch.UutilsFile{id: {Checked: true, Build: "0.2.2", Names: []string{"ls", "cat", "rm", "env", "uutils-cat"}}}
	return &agent.RuleTable{
		Contract:  &agent.Contract{Exec: &agent.ExecSection{Allow: names}},
		CoreFiles: []agent.CoreFile{{ID: id, Kind: agent.CoreKindRust, Path: "/usr/lib/cargo/bin/coreutils/ls", Names: names}},
		ExecCommands: &agent.ExecCommands{Uutils: files, Index: execmatch.NewIndex(rows.Builtin(), nil,
			execmatch.IndexOptions{Uutils: files, UutilsTools: map[execmatch.ID][]string{id: names}})},
	}
}

// TestRustCoreFileStartIsNamedByItsEntry: an admitted start of a Rust core tools file the table holds to its grants'
// tools is named by the entry of the tool it ran, where every name leads to one path (NixOS's package); a prefixed name
// is its tool's entry.
func TestRustCoreFileStartIsNamedByItsEntry(t *testing.T) {
	id := execmatch.ID{Dev: 1, Ino: 2}
	c := compile(&Policy{Rules: rustCoreTable(id, "ls", "cat")})
	const core = "/nix/store/x-uutils-coreutils/bin/coreutils"
	c.execIDs = map[fileID][]execFile{{1, 2}: {
		{path: core, name: "exec[ls]", value: "/run/current-system/sw/bin/ls"},
		{path: core, name: "exec[uutils-cat]", value: "/run/current-system/sw/bin/uutils-cat"},
	}}
	img := execImage{id: fileID{1, 2}, link: core}
	for _, tc := range []struct {
		argv  []string
		want  string
		entry bool
		about string
	}{
		{[]string{"cat", "f"}, "exec[uutils-cat]", true, "cat started"},
		{[]string{"/run/current-system/sw/bin/ls"}, "exec[ls]", true, "ls by its path"},
		{[]string{"rm", "x"}, "exec[ls]", false, "a tool no entry of the file names"},
		{[]string{"x"}, "exec[ls]", false, "a name that picks no tool"},
	} {
		if got, entry := c.coreFileRule("exec[ls]", img, tc.argv); got != tc.want || entry != tc.entry {
			t.Errorf("%s: %q entry %v, want %q entry %v", tc.about, got, entry, tc.want, tc.entry)
		}
	}
}

// TestCoreFileStartIsNamedByItsEntry: an admitted start of a GNU coreutils file the table constrains is named by the
// entry of the program it ran, not by the file's first entry (measured on NixOS before ADR 0174 D18: rm admitted beside
// ls was recorded allow exec[ls]); a floor rule that is no entry of the file is kept.
func TestCoreFileStartIsNamedByItsEntry(t *testing.T) {
	id := execmatch.ID{Dev: 1, Ino: 2}
	c := compile(&Policy{Rules: coreTable(id)})
	core := "/nix/store/x-coreutils/bin/coreutils"
	c.execIDs = map[fileID][]execFile{{1, 2}: {
		{path: core, name: "exec[ls]", value: "/run/current-system/sw/bin/ls"},
		{path: core, name: "exec[rm]", value: "/run/current-system/sw/bin/rm"},
	}}
	img := execImage{id: fileID{1, 2}, link: core}
	for _, tc := range []struct {
		rule  string
		argv  []string
		want  string
		entry bool
		about string
	}{
		{"exec[ls]", []string{"rm", "x"}, "exec[rm]", true, "rm started"},
		{"exec[ls]", []string{"/run/current-system/sw/bin/ls"}, "exec[ls]", true, "ls by its path"},
		{"exec[ls]", nil, "exec[ls]", false, "no argv"},
		{"live.fence[exec:/x]", []string{"rm"}, "live.fence[exec:/x]", false, "another rule"},
		{"exec[ls]", []string{"cat", "f"}, "exec[ls]", false, "a tool no entry of the file names"},
	} {
		if got, entry := c.coreFileRule(tc.rule, img, tc.argv); got != tc.want || entry != tc.entry {
			t.Errorf("%s: %q entry %v, want %q entry %v", tc.about, got, entry, tc.want, tc.entry)
		}
	}
}

// TestNewRefusesAHeldCoreFileTheTableDidNotRead is condition 6 through New, where the run starts: the exec grant holds a
// file the recognizer says is GNU's coreutils, and New refuses the run unless that file's identity is the one the table
// constrained. Removing the call from New fails the second case.
func TestNewRefusesAHeldCoreFileTheTableDidNotRead(t *testing.T) {
	const file = "/nix/store/x-coreutils/bin/coreutils"
	f := newFake()
	id := fakeID(file)
	held := execmatch.ID{Dev: id.dev, Ino: id.ino}
	prev := coreFile
	t.Cleanup(func() { coreFile = prev })
	coreFile = func(p string) (string, execmatch.ID, bool) { return "", held, p == file }
	for name, tc := range map[string]struct {
		compiled execmatch.ID
		refused  bool
	}{
		"the file the table constrained":         {compiled: held},
		"a file the table did not read (a swap)": {compiled: execmatch.ID{Dev: held.Dev, Ino: held.Ino + 1}, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			pol := testPolicy(nil, nil, nil)
			pol.Rules = coreTable(tc.compiled)
			pol.Rules.Exec = []agent.ExecRule{{Raw: "ls", Path: file, Source: agent.ExecSourceAllow, Verdict: agent.VerdictAllow}}
			_, err := New(testListener(), pol, &testSink{}, Options{kernel: f, Workers: 1})
			if (err != nil) != tc.refused || err != nil && !errors.Is(err, ErrPolicy) {
				t.Errorf("New: %v, want refused %v", err, tc.refused)
			}
		})
	}
}

// TestCoreFileStartNamesItsEntryOnTheKernelsLine: where the exec's line is the kernel's (a decision plane), the plane
// names a constrained GNU file by one entry, its first, so cat admitted beside ls was recorded exec[ls] at Plus and Max
// while this loop's own line (Basic) read exec[cat]. The exec's naming carries the program's entry, which the kernel's
// line takes once the kernel confirms the vector (ExecNaming.RuntimeRule).
func TestCoreFileStartNamesItsEntryOnTheKernelsLine(t *testing.T) {
	const core = "/nix/store/x-coreutils/bin/coreutils"
	const ls, cat = "/run/current-system/sw/bin/ls", "/run/current-system/sw/bin/cat"
	id := fakeID(core)
	held := execmatch.ID{Dev: id.dev, Ino: id.ino}
	prev := coreFile
	t.Cleanup(func() { coreFile = prev })
	coreFile = func(p string) (string, execmatch.ID, bool) { return "", held, p == core }
	f := newFake()
	f.statIDs[ls], f.statIDs[cat] = id, id
	f.evalLinks[ls], f.evalLinks[cat] = core, core
	f.images = map[string]execImage{cat: {id: id, linked: true, link: core, here: true, head: []byte("\x7fELF")}}
	pol := testPolicy(nil, nil, nil)
	pol.Rules = coreTable(held, "ls", "cat")
	pol.Rules.Record = agent.RecordFull
	pol.Rules.Exec = []agent.ExecRule{
		{Raw: "ls", Path: ls, Basename: "ls", ByName: true, Source: agent.ExecSourceAllow, Verdict: agent.VerdictAllow},
		{Raw: "cat", Path: cat, Basename: "cat", ByName: true, Source: agent.ExecSourceAllow, Verdict: agent.VerdictAllow},
	}
	l, sink, pinner := pinnedLoop(t, f, pol)
	l.mono = func() uint64 { return 100 }
	execAt(l, f, nrFor(t, "execve"), 42, 0, cat, "cat", "f.txt")
	wantExecAnswer(t, f, record.VerdictAllow)
	if len(pinner.writes) != 1 || len(sink.all()) != 0 {
		t.Fatalf("%d pins, %d lines of the loop's: want the kernel's line", len(pinner.writes), len(sink.all()))
	}
	if n, ok := l.ContinuedExec(42, 42, 777*proc.NanosPerTick, 110); !ok || n.RuntimeRule != "exec[cat]" {
		t.Fatalf("naming rule %q (%v), want exec[cat] for the kernel's line", n.RuntimeRule, ok)
	}
}

// TestExecPinGuardsAConstrainedRustCoreTool: in a pinned run whose only command rule is the Rust core tools file held to
// ls (no deny or ask entry), an admitted start of it carries the pin's guard bit, so the kernel holds the names it was
// decided under and refuses it traced (ADR 0174 D23); the allow side's own reading names no ruled tool, so the bit
// comes from the file, not from the result. A start under a name that picks another tool is refused and writes no pin.
func TestExecPinGuardsAConstrainedRustCoreTool(t *testing.T) {
	nr := nrFor(t, "execve")
	const ls, uu = "/usr/bin/ls", "/usr/lib/cargo/bin/coreutils/ls"
	id := fakeID(uu)
	held := execmatch.ID{Dev: id.dev, Ino: id.ino}
	prev := coreFile
	t.Cleanup(func() { coreFile = prev })
	coreFile = func(p string) (string, execmatch.ID, bool) { return agent.CoreKindRust, held, p == uu }
	stubHostFacts(t, []byte("1\n"), nil)
	for _, tc := range []struct {
		name string
		argv []string
		want record.Verdict
	}{
		{"ls", []string{"ls", "-l"}, record.VerdictAllow},
		{"ls under argv[0] rm", []string{"rm", "-r", "t"}, record.VerdictRefused},
	} {
		f := newFake()
		f.statIDs[ls] = id
		f.evalLinks[ls] = uu
		f.images = map[string]execImage{ls: {id: id, linked: true, nlink: 115, link: uu, here: true, head: []byte("\x7fELF")}}
		pol := testPolicy(nil, nil, nil)
		pol.Rules = rustCoreTable(held)
		pol.Rules.Record = agent.RecordFull
		pol.Rules.Exec = []agent.ExecRule{{Raw: "ls", Path: ls, Basename: "ls", ByName: true, Source: agent.ExecSourceAllow, Verdict: agent.VerdictAllow}}
		l, _, pinner := pinnedLoop(t, f, pol)
		execAt(l, f, nr, 42, 0, ls, tc.argv...)
		wantExecAnswer(t, f, tc.want)
		if tc.want != record.VerdictAllow {
			if len(pinner.writes) != 0 {
				t.Errorf("%s: %d pins written for a refused start", tc.name, len(pinner.writes))
			}
			continue
		}
		if len(pinner.writes) != 1 {
			t.Fatalf("%s: %d pins written, want 1", tc.name, len(pinner.writes))
		}
		if p := decodePin(pinner.writes[0].pin); p.Flags&execpin.FlagGuard == 0 {
			t.Errorf("%s: pin flags %#x, want the guard bit", tc.name, p.Flags)
		}
	}
}
