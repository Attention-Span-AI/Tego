// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

type nameNopAnchor struct{}

func (nameNopAnchor) Append(string, string) error       { return nil }
func (nameNopAnchor) Head(string) (string, bool, error) { return "", false, nil }

const (
	nameContract = "/home/u/agents/a.yaml"
	nameOldJq    = "/nix/store/aaaaaaaa-jq-1.8.2-bin/bin/jq"
	nameNewJq    = "/nix/store/bbbbbbbb-jq/bin/jq"
)

// nameRepo writes one earlier run of nameContract in cwd that bound jq to nameOldJq, and writes flake.nix in it when
// writer is true, through the real Writer.
func nameRepo(t *testing.T, cwd string, writer bool) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "runs")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	id := "r-00000000-0000000000001-aaaaaa"
	w, err := ledger.Open(filepath.Join(root, id), record.RunRef{ID: id, Agent: "a"}, ledger.WithAnchor(nameNopAnchor{}))
	if err != nil {
		t.Fatal(err)
	}
	start := record.RunStartPayload{Tier: "landlock", Capture: "off", Command: []string{"bash"}, RecordMinor: record.Minor, Cwd: cwd,
		ContractSource: &record.ContractSource{Path: nameContract}, ExecPath: []string{"/nix/store/aaaaaaaa-jq-1.8.2-bin/bin"}, ExecPathFrom: record.ExecPathInherited,
		ExecBound: []record.ExecBound{{Name: "jq", File: nameOldJq}}}
	if err := w.WriteRunStart(start); err != nil {
		t.Fatal(err)
	}
	if writer {
		e := &record.Event{Kind: record.KindFS, Source: record.SourceSupervisor, PID: 9, TID: 9, MonoNS: 2, Rule: "fs.write[proj]",
			Verdict: record.VerdictAllow, Authority: record.AuthorityRule, Attr: record.Unattributed()}
		if err := e.SetPayload(record.FSPayload{Op: record.FSOpen, Path: cwd + "/flake.nix", Flags: 0o1101}); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(record.RunEndPayload{Reason: "exit"}); err != nil {
		t.Fatal(err)
	}
	return root
}

// nameFilesStandIn makes the last run's file exist, and the new one a shell script, for the rest of the test.
func nameFilesStandIn(t *testing.T) {
	t.Helper()
	oldExists, oldKind := nameFileExists, nameFileKind
	t.Cleanup(func() { nameFileExists, nameFileKind = oldExists, oldKind })
	nameFileExists = func(f string) bool { return f == nameOldJq }
	nameFileKind = func(string) string { return "a shell script" }
}

func nameTable(file string) *agent.RuleTable {
	return &agent.RuleTable{PATH: filepath.Dir(file) + ":/run/current-system/sw/bin",
		Exec: []agent.ExecRule{{Raw: "jq", Path: file, ByName: true, Source: agent.ExecSourceAllow}}}
}

// TestNameNoticeSaysWhenAStoreNameLeadsElsewhere: the block names the name, both files, the run that wrote the shell's files
// and the limits; it is empty when the file is the same, in another folder, for another contract, on a first run, and
// when the name is not found in a store folder.
func TestNameNoticeSaysWhenAStoreNameLeadsElsewhere(t *testing.T) {
	nameFilesStandIn(t)
	cwd := t.TempDir()
	root := nameRepo(t, cwd, true)
	repo := ledger.NewRunRepository(root)
	text := nameNotice(context.Background(), repo, nameTable(nameNewJq), nameContract, cwd, "tego run")
	for _, want := range []string{"tego run: warning: since the last run of a.yaml in this folder (r-00000000-0000000000001-aaaaaa,", "  jq: " + nameOldJq + " -> " + nameNewJq + " (now ",
		"written since then by run r-00000000-0000000000001-aaaaaa (flake.nix).", "only after your shell has already run the project's code as you. The run starts."} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	for name, got := range map[string]string{
		"the same file":    nameNotice(context.Background(), repo, nameTable(nameOldJq), nameContract, cwd, "tego run"),
		"another folder":   nameNotice(context.Background(), repo, nameTable(nameNewJq), nameContract, cwd+"/sub", "tego run"),
		"another contract": nameNotice(context.Background(), repo, nameTable(nameNewJq), "/home/u/agents/b.yaml", cwd, "tego run"),
		"a name in a profile": nameNotice(context.Background(), repo, &agent.RuleTable{PATH: "/run/current-system/sw/bin",
			Exec: []agent.ExecRule{{Raw: "jq", Path: "/run/current-system/sw/bin/jq", ByName: true, Source: agent.ExecSourceAllow}}}, nameContract, cwd, "tego run"),
	} {
		if got != "" {
			t.Errorf("%s: a block was printed:\n%s", name, got)
		}
	}
	empty := ledger.NewRunRepository(filepath.Join(t.TempDir(), "none"))
	if got := nameNotice(context.Background(), empty, nameTable(nameNewJq), nameContract, cwd, "tego run"); got != "" {
		t.Errorf("a first run: a block was printed:\n%s", got)
	}
}

// TestWriteNameNoticeReadsNoLedgerWithoutAStoreName: on a machine with no /nix/store, a table with no name in a store folder
// prints nothing and does not ask for the ledger root; one with a name and a last run that bound another file prints the
// block to stderr before the agent starts. (A machine with a store reads the ledger for every bare name: see
// TestWriteNameNoticeReadsTheLedgerOnAMachineWithAStoreAndNeverWithout.)
func TestWriteNameNoticeReadsNoLedgerWithoutAStoreName(t *testing.T) {
	nameFilesStandIn(t)
	oldStore := agent.NixStorePresent
	t.Cleanup(func() { agent.NixStorePresent = oldStore })
	agent.NixStorePresent = func() bool { return false }
	asked := 0
	old := ledgerRootOf
	t.Cleanup(func() { ledgerRootOf = old })
	cwd := t.TempDir()
	root := nameRepo(t, cwd, false)
	ledgerRootOf = func(*config.Machine) (string, error) { asked++; return root, nil }
	t.Chdir(cwd)
	var out bytes.Buffer
	src := &record.ContractSource{Path: nameContract}
	profile := &agent.RuleTable{PATH: "/run/current-system/sw/bin", Exec: []agent.ExecRule{{Raw: "jq", Path: "/run/current-system/sw/bin/jq", ByName: true, Source: agent.ExecSourceAllow}}}
	writeNameNotice(context.Background(), &out, "tego run", nil, profile, src)
	if asked != 0 || out.Len() != 0 {
		t.Fatalf("no store name: asked %d times, printed %q", asked, out.String())
	}
	writeNameNotice(context.Background(), &out, "tego run", nil, nameTable(nameNewJq), nil)
	if asked != 0 || out.Len() != 0 {
		t.Fatalf("no contract file: asked %d times, printed %q", asked, out.String())
	}
	writeNameNotice(context.Background(), &out, "tego run", nil, nameTable(nameNewJq), src)
	if asked != 1 || !strings.Contains(out.String(), "-> "+nameNewJq) || !strings.Contains(out.String(), "No run's record names a write to the files it is built from since then.") {
		t.Fatalf("asked %d times, printed %q", asked, out.String())
	}
	// One line per sentence, with real newlines: Printable would turn a newline into the two characters \n.
	if lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n"); len(lines) != 4 || strings.Contains(out.String(), `\n`) ||
		!strings.HasPrefix(lines[0], "tego run: warning: since the last run of a.yaml") || !strings.HasPrefix(lines[1], "  jq: ") {
		t.Fatalf("the block is not four lines: %q", out.String())
	}
}
