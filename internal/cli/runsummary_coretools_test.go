// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// coreSeam makes /run/current-system/ the GNU file's place, with the programs the fixture's folder holds.
func coreSeam(t *testing.T, programs ...string) {
	t.Helper()
	prev := coreToolAt
	t.Cleanup(func() { coreToolAt = prev })
	coreToolAt = func(path, name string) (kind, tool string, core bool) {
		if !strings.HasPrefix(path, "/run/current-system/") {
			return "", "", false
		}
		if slices.Contains(programs, name) {
			return "", name, true
		}
		return "", "", true
	}
}

// rustSeam makes /usr/bin/ the place of the Rust core tools' file, with the tools the fixture links.
func rustSeam(t *testing.T, tools ...string) {
	t.Helper()
	prev := coreToolAt
	t.Cleanup(func() { coreToolAt = prev })
	coreToolAt = func(path, name string) (kind, tool string, core bool) {
		if !strings.HasPrefix(path, "/usr/bin/") {
			return "", "", false
		}
		if slices.Contains(tools, name) {
			return agent.CoreKindRust, name, true
		}
		return agent.CoreKindRust, "", true
	}
}

// TestRunSummarySaysWhyARustCoreToolWasRefused (ADR 0174 D23): where the core tools are one Rust program file, a tool
// refused because no grant names it gets the line that says what to add, also when it was started through another
// tool's link; a start whose names pick no one tool is told so and never advised to add coreutils; and a refusal that is
// a worded entry's, under the same rule name, gets none: by its command_via, or, for a start that named its tool in
// argv[1], by a pathname that picks no tool.
func TestRunSummarySaysWhyARustCoreToolWasRefused(t *testing.T) {
	rustSeam(t, "rm", "ls", "cat")
	const add = "the core tools are one program file on this system, and only the names the contract grants start from it: add rm to exec.allow\n"
	for name, tc := range map[string]struct {
		r    refusedExec
		want string
	}{
		"a tool no grant names":              {refusedExec{"/usr/bin/rm", "exec.args[rm]", "multicall"}, "  /usr/bin/rm: refused, " + add},
		"through another tool's link":        {refusedExec{"/usr/bin/ls", "exec.args[rm]", "multicall"}, "  /usr/bin/ls: refused, " + add},
		"a worded entry, by its name":        {refusedExec{"/usr/bin/rm", "exec.args[rm]", "name"}, ""},
		"a worded entry, the tool in argv1":  {refusedExec{"/usr/bin/coreutils", "exec.args[rm]", "multicall"}, ""},
		"GNU's via on the Rust file":         {refusedExec{"/usr/bin/rm", "exec.args[rm]", "argv0"}, ""},
		"another file":                       {refusedExec{"/opt/x/rm", "exec.args[rm]", "multicall"}, ""},
		"names that pick no one tool":        {refusedExec{"/usr/bin/coreutils", "exec.args[coreutils]", "multicall"}, "pick no one core tool"},
		"a link of another name, as no tool": {refusedExec{"/usr/bin/x", "exec.args[coreutils]", "multicall"}, "pick no one core tool"},
	} {
		t.Run(name, func(t *testing.T) {
			got := coreToolLines(coreReceipt(t, tc.r))
			switch {
			case tc.want == "" && got != "":
				t.Errorf("line %q, want none", got)
			case tc.want != "" && !strings.Contains(got, tc.want):
				t.Errorf("line %q, want %q", got, tc.want)
			case strings.Contains(tc.want, "no one core tool") && (strings.Contains(got, "add ") || strings.Contains(got, "exec.allow")):
				t.Errorf("line %q advises an entry for a start that picked no tool", got)
			}
		})
	}
}

// TestRunSummarySaysWhyACoreScriptWasRefused (ADR 0174 D23): a #!/usr/bin/env script the Rust core tools' name rule
// refused for its own name is told how to start, never to add the tool its name ends with, which would not start it, nor
// to take another name, which starts it on Ubuntu's build and not on NixOS's; one refused because env itself is not
// granted is told to add env; and a script with an interpreter of its own, a file that is no script and a refusal of
// another kind get no line.
func TestRunSummarySaysWhyACoreScriptWasRefused(t *testing.T) {
	rustSeam(t, "env", "test", "install")
	dir := t.TempDir()
	script := func(name, first string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(first), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	env, own := script("run_test.sh", "#!/usr/bin/env bash\n"), script("own_test.sh", "#!/opt/bash\n")
	for name, tc := range map[string]struct {
		r         refusedExec
		want, not string
	}{
		"its own name ends with a tool's": {refusedExec{env, "exec.args[test]", "multicall"}, "start the script through its interpreter", "exec.allow"},
		"its names pick no one tool":      {refusedExec{env, "exec.args[coreutils]", "multicall"}, "start the script through its interpreter", "exec.allow"},
		"env is not granted":              {refusedExec{env, "exec.args[env]", "multicall"}, "add env to exec.allow", "through its interpreter"},
		"another interpreter":             {refusedExec{own, "exec.args[test]", "multicall"}, "", ""},
		"no script":                       {refusedExec{script("x_test", "x"), "exec.args[test]", "multicall"}, "", ""},
		"a worded entry of env":           {refusedExec{env, "exec.args[env]", "shebang"}, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := coreToolLines(coreReceipt(t, tc.r))
			if tc.want == "" {
				if got != "" {
					t.Errorf("line %q, want none", got)
				}
				return
			}
			if !strings.Contains(got, tc.want) || strings.Contains(got, tc.not) || strings.Contains(got, "a name that") || strings.Count(got, "\n") != 1 {
				t.Errorf("line %q, want one that says %q and not %q", got, tc.want, tc.not)
			}
		})
	}
}

// refusedExec is one refused exec of a run: the path, the rule the line names and its command_via.
type refusedExec struct{ path, rule, via string }

// coreReceipt is the receipt of a ledger holding the given refused execs, built by the receipt's own pass.
func coreReceipt(t *testing.T, refusals ...refusedExec) *receipt.Receipt {
	t.Helper()
	root := gcRoot(t)
	runID, err := identity.NewRunID([32]byte{}, time.Now(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := string(runID)
	w, err := ledger.Open(filepath.Join(root, id), record.RunRef{ID: id, Agent: "tester"})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{Command: []string{"bash", "-c", "x"}, Cwd: "/home/u/proj", Tier: "landlock", TegoVersion: "test",
		Kernel: "test", ContractHash: strings.Repeat("a", 64), LauncherPID: 1, LauncherStartNS: 1, RecordMinor: record.Minor}); err != nil {
		t.Fatal(err)
	}
	for i, r := range refusals {
		ex := ledgertest.Event(t, record.KindExec, struct {
			record.ExecPayload
			CommandVia string `json:"command_via,omitempty"`
		}{record.ExecPayload{Path: r.path, Argv: []string{"x"}, ExecID: fmt.Sprintf("r/%d/1", 100+i)}, r.via}, func(e *record.Event) {
			e.Source, e.Rule, e.Verdict, e.Reason, e.Authority, e.Attr = record.SourceSeccomp, r.rule, record.VerdictRefused, record.ReasonExecNotAllowed, record.AuthorityRule, record.Unattributed()
		})
		if err := w.Append(ex); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit, ExitCode: 1}); err != nil {
		t.Fatal(err)
	}
	r, err := ledger.OpenReader(filepath.Join(root, id))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	rc, err := receipt.Compute(t.Context(), r, receipt.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return rc
}

const (
	coreRM    = "/run/current-system/sw/bin/rm"
	coreCat   = "/run/current-system/sw/bin/cat"
	coreItsel = "/run/current-system/sw/bin/coreutils"
)

// TestRunSummarySaysWhyACoreToolWasRefused is condition 9 of ADR 0174 D18's review: a core tool refused because the
// contract does not grant its name, on a system whose core tools are one GNU program file, gets a line that says so and
// what to add, once a name; a refusal of another file, or under another rule, gets none.
func TestRunSummarySaysWhyACoreToolWasRefused(t *testing.T) {
	coreSeam(t, "rm", "dd", "cat")
	rc := coreReceipt(t,
		refusedExec{coreRM, "exec.args[rm]", "argv0"},
		refusedExec{coreRM, "exec.args[rm]", "argv0"},
		refusedExec{"/run/current-system/sw/bin/dd", "exec.args[dd]", "shebang"},
		refusedExec{"/usr/bin/git", "exec.args[git]", "argv0"},
		refusedExec{coreRM, "exec.deny[rm]", "name"},
	)
	got := coreToolLines(rc)
	want := "  /run/current-system/sw/bin/rm: refused, the core tools are one program file on this system, and only the names the " +
		"contract grants start from it: add rm to exec.allow\n" +
		"  /run/current-system/sw/bin/dd: refused, the core tools are one program file on this system, and only the names the " +
		"contract grants start from it: add dd to exec.allow\n"
	if got != want {
		t.Errorf("lines:\n%s\nwant:\n%s", got, want)
	}
	if d := (&endSummary{rc: rc}).disclosures(); !strings.Contains(d, want) {
		t.Errorf("the summary's disclosures %q lack the lines", d)
	}
}

// TestRunSummaryAdvisesNothingForAGrantedCoreTool is must-fix 1 of the review: with "cat -n" allowed, a refused plain
// cat has the same rule name as a core tool the contract grants nowhere, but it was refused by its words (command_via
// name, not the file's name rule), and advising "add cat" would drop them.
func TestRunSummaryAdvisesNothingForAGrantedCoreTool(t *testing.T) {
	coreSeam(t, "rm", "cat")
	rc := coreReceipt(t, refusedExec{coreCat, "exec.args[cat]", "name"})
	if got := coreToolLines(rc); got != "" {
		t.Errorf("a refusal by a worded allow got %q", got)
	}
}

// TestRunSummaryNeverAdvisesTheWholeFile is must-fix 1's other half: a start that used the file as coreutils itself (its
// name, or no name) is refused exec.args[coreutils], and adding coreutils to exec.allow lets every core tool start, so the
// line says what the start did and never "add coreutils". A name that is no program of the file is told the same way.
func TestRunSummaryNeverAdvisesTheWholeFile(t *testing.T) {
	coreSeam(t, "rm")
	for name, r := range map[string]refusedExec{
		"coreutils itself":       {coreItsel, "exec.args[coreutils]", "argv0"},
		"an empty argv[0]":       {coreRM, "exec.args[coreutils]", "argv0"},
		"a name that is no tool": {coreRM, "exec.args[xcoreutils]", "argv0"},
	} {
		t.Run(name, func(t *testing.T) {
			got := coreToolLines(coreReceipt(t, r))
			if got == "" || strings.Contains(got, "add ") || strings.Contains(got, "exec.allow") {
				t.Errorf("line %q: want one that says the file ran as coreutils itself and advises nothing to add", got)
			}
			if !strings.Contains(got, "as coreutils itself") {
				t.Errorf("line %q does not say the start used the file as coreutils itself", got)
			}
		})
	}
}
