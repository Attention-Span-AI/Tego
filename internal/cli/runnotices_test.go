// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"flag"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/limits"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// A run prints a notice only when it needs the person's action or when it enforces less than the contract wrote
// (G10): the informational notes (a redundant rule, held reads' cost) are left out of the start, and -v prints
// every one. A warning about a rule the contract wrote, and an error, are never left out.
func TestRunNoticesLeaveOutInformationalNotes(t *testing.T) {
	warn := func(code string) agent.Diagnostic {
		return agent.Diagnostic{Code: code, Message: code + " message", Severity: agent.SeverityWarning}
	}
	quiet := []agent.Diagnostic{warn(agent.CodeRedundantRule), warn(agent.CodeHeldReads)}
	kept := []agent.Diagnostic{
		warn(agent.CodeUnenforced), warn(agent.CodeExecWritable), warn(agent.CodeGlobNoMatch), warn(agent.CodeMountWarning),
		warn(agent.CodeDenyReadDisabled), warn(agent.CodeExecRuleCoverage),
		{Code: agent.CodeRedundantRule, Message: "an error is never a note", Severity: agent.SeverityError},
	}
	all := append(append([]agent.Diagnostic{}, quiet...), kept...)
	got := runNotices(all, false)
	if len(got) != len(kept) {
		t.Fatalf("quiet start printed %+v, want the %d findings that need action or mean less is enforced", got, len(kept))
	}
	for i, d := range got {
		if d.Code != kept[i].Code || d.Severity != kept[i].Severity {
			t.Errorf("quiet start finding %d = %+v, want %+v", i, d, kept[i])
		}
	}
	if got := runNotices(all, true); len(got) != len(all) {
		t.Fatalf("-v printed %d findings, want all %d", len(got), len(all))
	}
	if len(all) != len(quiet)+len(kept) || all[0].Code != agent.CodeRedundantRule {
		t.Fatal("the filter edited the caller's slice")
	}
}

// The notice the owner saw above Codex: a write entry that is a mount point (/dev/pts) is a note, so a quiet start
// leaves it out and -v prints it; a mount warning that says a rule covers less (an overlay) is not a note.
func TestRunNoticesAMountPointIsANote(t *testing.T) {
	c, _, err := agent.LoadBytes("c.yaml", []byte("version: 0\nname: n\ncommand: [\"/bin/true\"]\nfs:\n  write: [\"/dev/shm/\"]\n"), nil)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	_, ds, err := agent.Compile(c, config.Builtin(), agent.Offline())
	if err != nil {
		t.Fatalf("compile: %v %v", err, ds)
	}
	var mounts int
	for _, d := range ds {
		if d.Code == agent.CodeMountWarning && strings.Contains(d.Message, "is a mount point") {
			mounts++
			if !d.Informational() {
				t.Errorf("%q is not informational", d.Message)
			}
		}
	}
	if mounts == 0 {
		t.Fatalf("compile gave no mount-point note for /dev/shm/: %+v", ds)
	}
	for _, d := range runNotices(ds, false) {
		if strings.Contains(d.Message, "is a mount point") {
			t.Errorf("a quiet start printed %q", d.Message)
		}
	}
	var out bytes.Buffer
	if err := agent.WriteDiagnostics(&out, runNotices(ds, true)); err != nil || !strings.Contains(out.String(), "is a mount point") {
		t.Errorf("-v lacks the mount note (%v):\n%s", err, out.String())
	}
	if (agent.Diagnostic{Code: agent.CodeMountWarning, Severity: agent.SeverityWarning}).Informational() {
		t.Error("a mount warning that is not the mount-point note is informational")
	}
}

// tego run takes -v and --verbose; neither is taken by another flag.
func TestRunTakesVerbose(t *testing.T) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	cmdRun().Flags(fs)
	if err := fs.Parse([]string{"-v"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"v", "verbose"} {
		if fs.Lookup(name) == nil {
			t.Errorf("tego run has no -%s", name)
		}
	}
	if got := fs.Lookup("v").Value.String(); got != "true" {
		t.Errorf("-v = %s, want true", got)
	}
}

// internal/check/status leaves the runtime's no-price-table gap out of its gap line by this spelling, and the read
// side may not import the runtime to share the constant.
func TestStatusNoPriceTableSpellingMatchesTheRuntime(t *testing.T) {
	if limits.GapNoPriceTable != "no-price-table" {
		t.Fatalf("limits.GapNoPriceTable = %q: internal/check/status filters the literal no-price-table", limits.GapNoPriceTable)
	}
}

// TestRunNoticesInATerminal: in a terminal without -v, warnings are one line with their count; errors print in full,
// and -v or piped output print every warning.
func TestRunNoticesInATerminal(t *testing.T) {
	old := stderrIsTerminal
	t.Cleanup(func() { stderrIsTerminal = old })
	ds := []agent.Diagnostic{
		{Code: agent.CodeUnenforced, Message: "argv is copied", Severity: agent.SeverityWarning, OfLevel: true},
		{Code: agent.CodeExecRuleCoverage, Message: "every image's #! line", Severity: agent.SeverityWarning, OfLevel: true},
	}
	stderrIsTerminal = func() bool { return true }
	var out bytes.Buffer
	writeRunNotices(&out, ds, runOptions{})
	if got := out.String(); got != "! 2 notes on how exactly this protection level enforces these rules. To read them: run with -v\n" {
		t.Errorf("terminal:\n%s", got)
	}
	// What switches a protection off is printed whole beside the count, though its code may be one of the counted ones'.
	out.Reset()
	writeRunNotices(&out, []agent.Diagnostic{ds[0],
		{File: "agent.yaml", Code: agent.CodeDenyReadDisabled, Message: "deny_read: [] disables the built-in list", Severity: agent.SeverityWarning},
		{File: "agent.yaml", Code: agent.CodeUnenforced, Message: "relaxes the built-in deny_read entry", Severity: agent.SeverityWarning},
	}, runOptions{})
	for _, want := range []string{"! 1 note on how", "deny_read: [] disables the built-in list", "relaxes the built-in deny_read entry"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("terminal lacks %q:\n%s", want, &out)
		}
	}
	for _, c := range []struct {
		name     string
		terminal bool
		verbose  bool
	}{{"-v", true, true}, {"piped", false, false}} {
		stderrIsTerminal = func() bool { return c.terminal }
		out.Reset()
		writeRunNotices(&out, ds, runOptions{verbose: c.verbose})
		if !strings.Contains(out.String(), "argv is copied") || !strings.Contains(out.String(), "#! line") {
			t.Errorf("%s:\n%s", c.name, &out)
		}
	}
}

// TestRunNoticesSayTheNetDefaultInATerminal: the net-default warning is the one line that says why a run of a contract
// with no net: section has its connects refused and how to open them (ADR 0179), so a terminal's quiet start prints it
// whole, beside the count of the other warnings, where every other warning is counted alone.
func TestRunNoticesSayTheNetDefaultInATerminal(t *testing.T) {
	old := stderrIsTerminal
	t.Cleanup(func() { stderrIsTerminal = old })
	stderrIsTerminal = func() bool { return true }
	ds := []agent.Diagnostic{
		{File: "agent.yaml", Code: agent.CodeNetDefault, Message: "no net: section, so every connection is refused", Severity: agent.SeverityWarning},
		{Code: agent.CodeUnenforced, Message: "argv is copied", Severity: agent.SeverityWarning, OfLevel: true},
	}
	var out bytes.Buffer
	writeRunNotices(&out, ds, runOptions{})
	want := "warning: agent.yaml: no net: section, so every connection is refused [net-default]\n" +
		"! 1 note on how exactly this protection level enforces these rules. To read it: run with -v\n"
	if got := out.String(); got != want {
		t.Errorf("terminal:\n%s\nwant:\n%s", got, want)
	}
}

// TestRunNoticesSayAKeyThatDoesNothingInATerminal: rules that reach the model directly carry no request through Tego, so
// a limit counted from the requests does nothing. A terminal's quiet start prints each such key, not only a count.
func TestRunNoticesSayAKeyThatDoesNothingInATerminal(t *testing.T) {
	old := stderrIsTerminal
	t.Cleanup(func() { stderrIsTerminal = old })
	stderrIsTerminal = func() bool { return true }
	c, _, err := agent.LoadBytes("c.yaml", []byte("version: 0\nname: n\ncommand: [\"/bin/true\"]\ncapture: off\nnet:\n  allow: [\"api.anthropic.com:443\"]\n"+
		"limits:\n  tokens: 1000\n  window: 24h\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, ds, err := agent.Compile(c, config.Builtin(), agent.Offline())
	if err != nil {
		t.Fatalf("compile: %v %v", err, ds)
	}
	var out bytes.Buffer
	writeRunNotices(&out, agent.ForTier(ds, "landlock"), runOptions{})
	for _, want := range []string{"c.yaml:8", "limits.tokens budget never trips", "c.yaml:9", "limits.window has nothing to add up"} {
		if strings.Count(out.String(), want) != 1 {
			t.Errorf("the start says %q %d times, want once:\n%s", want, strings.Count(out.String(), want), &out)
		}
	}
}

// NixOS row, round nineteen: a plain `sudo ... tego run` in a dev shell failed with "Package zlib was not found" (exit 127) and the
// run printed nothing, because the sudo finding was a note and a quiet start leaves notes out. It is a warning now, so the quiet
// start prints it (and -v too), exactly once.
func TestRunNoticesPrintsTheDevShellSudoWarningAtAQuietStart(t *testing.T) {
	src := profileSources(config.Builtin())
	c, _, err := agent.LoadBytes("c.yaml", []byte("version: 0\nname: n\nextends: [tego/no-secrets, tego/nix-dev-shell]\ncommand: [\"/bin/true\"]\n"), src)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	// the environment a run started through sudo has: SUDO_UID kept, the shell's variables gone
	_, ds, err := agent.Compile(c, config.Builtin(), agent.Offline(), agent.WithEnviron([]string{"PATH=/usr/bin", "HOME=/root", "SUDO_UID=1000"}))
	if err != nil {
		t.Fatalf("compile: %v %v", err, ds)
	}
	for _, verbose := range []bool{false, true} {
		n := 0
		for _, d := range runNotices(ds, verbose) {
			if d.Code == agent.CodeDevShellSudo {
				n++
				if d.Severity != agent.SeverityWarning || d.Class() != "warning" {
					t.Errorf("verbose %v: printed as %q", verbose, d.Class())
				}
			}
		}
		if n != 1 {
			t.Errorf("verbose %v: the sudo warning is printed %d times, want once:\n%+v", verbose, n, ds)
		}
	}
}
