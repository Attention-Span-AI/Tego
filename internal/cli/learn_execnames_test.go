// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestLearnWritesNamesWhereANameReachesTheFile: a run of revision 43 whose start line recorded the PATH its programs were
// found on, run through tego rules learn with the real compile as the self-check: a program a name reaches on that PATH is
// written as the name, one no name reaches (a file outside the PATH) keeps its path, and the contract it prints compiles.
func TestLearnWritesNamesWhereANameReachesTheFile(t *testing.T) {
	fixedEnviron(t)
	bin, other := resolvedTemp(t), resolvedTemp(t)
	for _, f := range []string{filepath.Join(bin, "mytool"), filepath.Join(other, "stray")} {
		if err := os.WriteFile(f, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	root := gcRoot(t)
	id := learnWriteRunAt43(t, root, []string{bin, "", "relative/bin"}, func(w *ledger.Writer) {
		for i, c := range []struct{ file, argv0 string }{{filepath.Join(bin, "mytool"), "mytool"}, {filepath.Join(other, "stray"), "stray"}} {
			e := ledgertest.Event(t, record.KindExec, record.ExecPayload{Path: c.file, Argv: []string{c.argv0}, ExecID: "r/" + strconv.Itoa(100+i) + "/1"}, func(e *record.Event) {
				e.Source, e.Rule, e.Verdict, e.Authority, e.Attr = record.SourceSeccomp, "unmatched", record.VerdictObserved, record.AuthorityRule, record.Unattributed()
			})
			if err := w.Append(e); err != nil {
				t.Fatal(err)
			}
		}
	})
	code, out, errs := run(t, "learn", id)
	if code != identity.ExitOK {
		t.Fatalf("exit %d (stderr %q)", code, errs)
	}
	if !strings.Contains(out, `- "mytool"`) || !strings.Contains(out, `- "`+filepath.Join(other, "stray")+`"`) || strings.Contains(out, filepath.Join(bin, "mytool")) {
		t.Errorf("want mytool by name and stray by path:\n%s", out)
	}
	if strings.Contains(out, "relative/bin") {
		t.Errorf("a PATH is never printed:\n%s", out)
	}
	file := filepath.Join(resolvedTemp(t), "learned.yaml")
	if err := os.WriteFile(file, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, diags, err := agent.Load(file, nil); err != nil || len(diags) > 0 {
		t.Fatalf("agent.Load: %v %v", err, diags)
	}
}

// learnWriteRunAt43 is learnWriteRun for a record of revision 43 that names execPath.
func learnWriteRunAt43(t *testing.T, root string, execPath []string, add func(*ledger.Writer)) string {
	t.Helper()
	return learnWriteRunStarting(t, root, execPath, []string{"true"}, "/usr/bin/true", "true", add)
}

// learnWriteRunStarting is learnWriteRunAt43 for a run of command whose first program, the command's own, is first (argv0 as
// it was started).
func learnWriteRunStarting(t *testing.T, root string, execPath, command []string, first, argv0 string, add func(*ledger.Writer)) string {
	t.Helper()
	return learnWriteRunIn(t, root, root, execPath, command, first, argv0, add)
}

// learnWriteRunIn is learnWriteRunStarting for a run whose working directory is cwd.
func learnWriteRunIn(t *testing.T, root, cwd string, execPath, command []string, first, argv0 string, add func(*ledger.Writer)) string {
	t.Helper()
	runID, err := identity.NewRunID([32]byte{}, time.Now(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := string(runID)
	w, err := ledger.Open(filepath.Join(root, id), record.RunRef{ID: id, Agent: "tester"})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{Command: command, Cwd: cwd, Tier: "observe", TegoVersion: "test",
		Kernel: "test", ContractHash: strings.Repeat("a", 64), LauncherPID: 1, LauncherStartNS: 1, RecordMinor: record.MinorAskResolverPath,
		ExecPath: execPath, ExecPathFrom: record.ExecPathInherited}); err != nil {
		t.Fatal(err)
	}
	firstEv := ledgertest.Event(t, record.KindExec, record.ExecPayload{Path: first, Argv: []string{argv0}, ExecID: "r/99/1"}, func(e *record.Event) {
		e.Source, e.Rule, e.Verdict, e.Authority, e.Attr = record.SourceSeccomp, "exec[true]", record.VerdictAllow, record.AuthorityRule, record.Unattributed()
	})
	if err := w.Append(firstEv); err != nil {
		t.Fatal(err)
	}
	add(w)
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestLearnSaysTheCommandIsNotTheRuns: a run whose command no contract can hold gives a file that starts the program
// alone, and learn says so where the person looks after --save: on stderr, not only in the file.
func TestLearnSaysTheCommandIsNotTheRuns(t *testing.T) {
	fixedEnviron(t)
	root := gcRoot(t)
	const note = "tego learn: warning: the run's command line had an empty word"
	for command, want := range map[string]bool{"true ": true, "true x": false} {
		id := learnWriteRunStarting(t, root, []string{"/usr/bin"}, strings.Split(command, " "), "/usr/bin/true", "true", func(*ledger.Writer) {})
		if code, _, errs := run(t, "learn", id); code != identity.ExitOK || strings.Contains(errs, note) != want {
			t.Errorf("command %q: exit %d, stderr:\n%s", command, code, errs)
		}
	}
}

// TestNoCommandPrintsARunsPath: a run's PATH names the person's other projects and tools (a client's bin folder), so the
// receipt, the event table and the proposal never print it. `tego events --json` and --raw print the stored lines, the
// ledger itself, which keeps it (docs/user/learn.md says so).
func TestNoCommandPrintsARunsPath(t *testing.T) {
	fixedEnviron(t)
	root := gcRoot(t)
	id := learnWriteRunAt43(t, root, []string{"/home/u/work/client-x/bin", "/usr/bin"}, func(w *ledger.Writer) {})
	for _, args := range [][]string{{"events", id}, {"events", id, "--cells"}, {"receipt", id}, {"receipt", id, "--json"}, {"learn", id}} {
		_, out, errs := run(t, args...)
		if strings.Contains(out, "client-x") || strings.Contains(errs, "client-x") {
			t.Errorf("tego %s prints the PATH:\n%s\n%s", strings.Join(args, " "), out, errs)
		}
	}
	// The stored record itself is given unedited, by every surface that gives the record: the two lists of the rule are this
	// test's two halves (the summaries above, the stored lines here).
	if _, out, _ := run(t, "events", id, "--json"); !strings.Contains(out, `"exec_path":["/home/u/work/client-x/bin","/usr/bin"]`) {
		t.Errorf("--json no longer prints the stored line:\n%s", out)
	}
	if _, out, _ := run(t, "events", id, "--raw"); !strings.Contains(out, `"exec_path":["/home/u/work/client-x/bin","/usr/bin"]`) {
		t.Errorf("--raw no longer prints the stored line:\n%s", out)
	}
}

// TestLearnWithNoNameForAnyProgramStillChecksItsProposal: when no name reaches any program the self-check compiles an empty
// allow list, which must not be an error: the programs are written by their paths.
func TestLearnWithNoNameForAnyProgramStillChecksItsProposal(t *testing.T) {
	fixedEnviron(t)
	bin, other := resolvedTemp(t), resolvedTemp(t)
	stray := filepath.Join(other, "stray")
	if err := os.WriteFile(stray, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	root := gcRoot(t)
	id := learnWriteRunAt43(t, root, []string{bin}, func(w *ledger.Writer) {
		e := ledgertest.Event(t, record.KindExec, record.ExecPayload{Path: stray, Argv: []string{"stray"}, ExecID: "r/100/1"}, func(e *record.Event) {
			e.Source, e.Rule, e.Verdict, e.Authority, e.Attr = record.SourceSeccomp, "unmatched", record.VerdictObserved, record.AuthorityRule, record.Unattributed()
		})
		if err := w.Append(e); err != nil {
			t.Fatal(err)
		}
	})
	code, out, errs := run(t, "learn", id)
	if code != identity.ExitOK || !strings.Contains(out, `- "`+stray+`"`) || strings.Contains(out, "Names could not be checked") {
		t.Fatalf("exit %d, stderr %q:\n%s", code, errs, out)
	}
}

// TestLearnWritesNoNameThatBindsThroughTheProjectFolder: a recorded PATH with an empty element before the folder that held the
// program (a leading colon) makes every compile bind the name to the project's own file of that name, which the agent may have
// written. Learn writes the program's path, never the name, and the proposal admits no file the run did not start.
func TestLearnWritesNoNameThatBindsThroughTheProjectFolder(t *testing.T) {
	fixedEnviron(t)
	t.Setenv("HOME", resolvedTemp(t))
	bin, proj := resolvedTemp(t), resolvedTemp(t)
	for _, f := range []string{filepath.Join(bin, "mytool"), filepath.Join(proj, "mytool")} {
		if err := os.WriteFile(f, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	root := gcRoot(t)
	id := learnWriteRunAt43(t, root, []string{"", bin}, func(w *ledger.Writer) {
		e := ledgertest.Event(t, record.KindExec, record.ExecPayload{Path: filepath.Join(bin, "mytool"), Argv: []string{"mytool"}, ExecID: "r/100/1"}, func(e *record.Event) {
			e.Source, e.Rule, e.Verdict, e.Authority, e.Attr = record.SourceSeccomp, "unmatched", record.VerdictObserved, record.AuthorityRule, record.Unattributed()
		})
		if err := w.Append(e); err != nil {
			t.Fatal(err)
		}
	})
	t.Chdir(proj)
	code, out, errs := run(t, "learn", id)
	if code != identity.ExitOK {
		t.Fatalf("exit %d (stderr %q)", code, errs)
	}
	if strings.Contains(out, `- "mytool"`) || !strings.Contains(out, `- "`+filepath.Join(bin, "mytool")+`"`) {
		t.Errorf("want the path and no name:\n%s", out)
	}
}

// TestLearnedFileCompilesOnACleanTreeWhenTheRunBuiltAProgram (round 23, B2): the run wrote ./hello and started it. The
// proposal leaves it out and says why, and the file compiles where hello does not exist yet.
func TestLearnedFileCompilesOnACleanTreeWhenTheRunBuiltAProgram(t *testing.T) {
	t.Setenv("HOME", resolvedTemp(t))
	bin, proj := resolvedTemp(t), resolvedTemp(t)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	fixedEnviron(t)
	tool := filepath.Join(bin, "mytool")
	hello := filepath.Join(proj, "hello")
	for _, f := range []string{tool, hello} {
		if err := os.WriteFile(f, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	root := gcRoot(t)
	id := learnWriteRunAt43(t, root, []string{bin}, func(w *ledger.Writer) {
		exec := func(file, argv0, id string) {
			e := ledgertest.Event(t, record.KindExec, record.ExecPayload{Path: file, Argv: []string{argv0}, ExecID: id}, func(e *record.Event) {
				e.Source, e.Rule, e.Verdict, e.Authority, e.Attr = record.SourceSeccomp, "unmatched", record.VerdictObserved, record.AuthorityRule, record.Unattributed()
			})
			if err := w.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		exec(tool, "mytool", "r/100/1")
		fsw := ledgertest.Event(t, record.KindFS, record.FSPayload{Op: record.FSOpen, Path: hello, Flags: 0o101}, func(e *record.Event) {
			e.Source, e.Rule, e.Verdict, e.Authority, e.Attr = record.SourceSeccomp, "unmatched", record.VerdictObserved, record.AuthorityRule, record.Unattributed()
		})
		if err := w.Append(fsw); err != nil {
			t.Fatal(err)
		}
		exec(hello, "./hello", "r/101/1")
	})
	code, out, errs := run(t, "learn", id)
	if code != identity.ExitOK {
		t.Fatalf("exit %d (stderr %q)", code, errs)
	}
	if strings.Contains(out, `- "`+hello+`"`) || !strings.Contains(out, "observed, not allowed: "+hello) || !strings.Contains(out, "the run wrote this file itself") {
		t.Errorf("the built program is written or not explained:\n%s", out)
	}
	file := filepath.Join(resolvedTemp(t), "learned.yaml")
	if err := os.WriteFile(file, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(hello); err != nil { // the clean tree
		t.Fatal(err)
	}
	if code, so, es := run(t, "compile", file, "--offline"); code != identity.ExitOK {
		t.Errorf("compile on a clean tree: exit %d\n%s\n%s", code, so, es)
	}
}

// TestLearnedFileOfADevShellBuildCompilesWithItsOwnTemporaryFolder (NixOS round 24, case 3; ADR 0174 D19): the run wrote in a
// dev shell's /tmp folder. The proposal grants nothing in /tmp, gives the run ./.tego/tmp/ and the four variables in its place,
// and compiles on a clean tree where .tego is not made yet, which is the run's to make.
func TestLearnedFileOfADevShellBuildCompilesWithItsOwnTemporaryFolder(t *testing.T) {
	t.Setenv("HOME", resolvedTemp(t))
	fixedEnviron(t)
	// The run's project is a folder named in the record and never made: the proposal offers ./.tego/tmp/ only to a
	// project away from the shared temporary roots, and a test's own folders are under /tmp wherever TMPDIR is /tmp
	// (a guest's root run, a hosted runner). The clean tree the file compiles on is a real one.
	const ws = "/home/tester/proj"
	proj := resolvedTemp(t)
	root := gcRoot(t)
	id := learnWriteRunIn(t, root, ws, []string{"/usr/bin"}, []string{"true"}, "/usr/bin/true", "true", func(w *ledger.Writer) {
		for _, f := range []string{filepath.Join(ws, "out", "a.o"), "/tmp/nix-shell-1234-0/ccAbC.s"} {
			e := ledgertest.Event(t, record.KindFS, record.FSPayload{Op: record.FSOpen, Path: f, Flags: 0o101}, func(e *record.Event) {
				e.Source, e.Rule, e.Verdict, e.Authority, e.Attr = record.SourceSeccomp, "unmatched", record.VerdictObserved, record.AuthorityRule, record.Unattributed()
			})
			if err := w.Append(e); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Chdir(proj)
	code, out, errs := run(t, "learn", id, "--workspace", ws)
	if code != identity.ExitOK {
		t.Fatalf("exit %d (stderr %q)", code, errs)
	}
	if strings.Contains(out, `- "/tmp/nix-shell`) || !strings.Contains(out, `- "./.tego/tmp/"`) || !strings.Contains(out, "\nenv:\n") {
		t.Fatalf("want no /tmp entry, the run's own temporary folder and the env section:\n%s", out)
	}
	for _, name := range []string{"TMPDIR", "TMP", "TEMP", "TEMPDIR"} {
		if !strings.Contains(out, "    "+name+": \"${TEGO_PROJECT_DIR}/.tego/tmp\"") {
			t.Errorf("the proposal does not set %s", name)
		}
	}
	// The same file on the clean tree: the folder the run wrote in exists there.
	file := filepath.Join(resolvedTemp(t), "learned.yaml")
	out = strings.ReplaceAll(out, ws, proj)
	if err := os.MkdirAll(filepath.Join(proj, "out"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, so, es := run(t, "compile", file, "--offline"); code != identity.ExitOK {
		t.Fatalf("the learned file does not compile with .tego missing: exit %d\n%s\n%s", code, so, es)
	}
	if _, err := os.Lstat(filepath.Join(proj, ".tego")); err == nil {
		t.Error("compile made .tego")
	}
}
