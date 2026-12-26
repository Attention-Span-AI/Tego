// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/control/draftcompile"
	"github.com/attention-span-ai/tego/internal/control/rules"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// A race-built process sleeps one second as it exits (the race runtime's atexit_sleep_ms), and a check waits for the exit
// of its compiler child, which the dashboard's draft compile starts as this binary: the children are given the setting in
// every process of this binary (anchor_test.go's TestMain gives the helpers theirs).
func init() {
	draftcompile.SetChildEnvForTest([]string{"GORACE=atexit_sleep_ms=0"})
}

// stretchDraftBudget gives every compile of a draft d. TestMain (anchor_test.go) calls it: that file may not import the
// dashboard's packages, and the lint config lists this one (engine-never-imports-control).
func stretchDraftBudget(d time.Duration) { draftcompile.StretchBudget(d) }

// savedDraftCompilerChild registers the dashboard compiler's child entrypoint for
// save parity tests. Keep the control import in this permitted cross-binary test.
func savedDraftCompilerChild(args []string, in io.Reader, out io.Writer) (bool, int) {
	return draftcompile.Helper(args, in, out)
}

// saveParityRun is an ended run in cwd that wrote under cwd/out, connected to an address and started a program: a
// draft from it has an fs.write entry, an address in net.allow and an exec entry.
func saveParityRun(t *testing.T, root, anchor, cwd string) string {
	t.Helper()
	return saveParityRunWith(t, root, anchor, cwd, nil, "", "")
}

// saveParityRunWith is saveParityRun with a change to the run_start line (nil: none) and a program the run starts after
// its command, by its path and argv[0] ("": none).
func saveParityRunWith(t *testing.T, root, anchor, cwd string, start func(*record.RunStartPayload), prog, argv0 string) string {
	t.Helper()
	rid, err := identity.NewRunID([32]byte{}, time.Now(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := string(rid)
	w, err := ledger.Open(filepath.Join(root, id), record.RunRef{ID: id, Agent: "bot"}, ledger.WithAnchor(ledger.NewFileChainAnchor(anchor)))
	if err != nil {
		t.Fatal(err)
	}
	rs := record.RunStartPayload{Command: []string{"sh", "bot.sh"}, Cwd: cwd, Tier: "landlock", Capture: "off",
		Capabilities: map[string]bool{string(backend.CapRecordExecOpenNet): true}}
	if start != nil {
		start(&rs)
	}
	if err := w.WriteRunStart(rs); err != nil {
		t.Fatal(err)
	}
	add := func(kind record.Kind, p any) {
		e := &record.Event{Kind: kind, Source: record.SourceSupervisor, PID: 1, TID: 1, Verdict: record.VerdictAllow, Rule: "unmatched",
			Attr: record.Unattributed(), Authority: record.AuthorityRule}
		if err := e.SetPayload(p); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	add(record.KindFS, record.FSPayload{Op: record.FSOpen, Path: filepath.Join(cwd, "out", "x.txt"), Flags: 0x241})
	add(record.KindNet, record.NetPayload{Dst: "104.20.23.154:443", Proto: "tcp"})
	add(record.KindExec, record.ExecPayload{Path: "/bin/sh", Argv: []string{"sh", "bot.sh"}, ExecID: "x/1/1"})
	if prog != "" {
		add(record.KindExec, record.ExecPayload{Path: prog, Argv: []string{argv0}, ExecID: "x/2/1"})
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestLearnSaveAndTheDashboardSaveTheSameFile: `tego learn <run> --save <name>` and the dashboard's New contract from
// the same run, saved to the user registry (rules.Service.CreateNew with Registry, the real compile of the machine
// config), write the same file in the same place, refused reads on and off, for names YAML would read as a number,
// a bool or a null as well, for a run whose programs keep their paths and one whose proposal names a program, every
// comment line included. The one difference is the header's "leaks:" line: learn judges leaks with its own rule
// (leak.go) and says so there, while the dashboard leaves leaks to the run's verdict (rulesview.Withhold), so its
// draft has no such line. For a run that leaked the two can also allow different addresses; this run leaked
// nothing.
//
// This file is one of the internal/cli tests allowed to import the dashboard (.golangci.yml
// engine-never-imports-control): the parity it checks spans both binaries.
func TestLearnSaveAndTheDashboardSaveTheSameFile(t *testing.T) {
	root, anchor, reg := saveHarness(t, "")
	project := filepath.Join(resolvedTemp(t), "bot")
	if err := os.MkdirAll(filepath.Join(project, "out"), 0o755); err != nil {
		t.Fatal(err)
	}
	id := saveParityRun(t, root, anchor, project)
	// A run of record revision 43 whose start line holds the PATH its programs were found on, and a program a name
	// reaches there: the proposal writes the name, which the command checks with a compile of its own and the dashboard
	// now checks with the same one (learn.CompiledAdmission).
	bin := filepath.Join(resolvedTemp(t), "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "mytool"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH")) // the saved file is compiled on this PATH, where the name must be found
	named := saveParityRunWith(t, root, anchor, project, func(rs *record.RunStartPayload) {
		rs.RecordMinor, rs.ExecPath, rs.ExecPathFrom = record.MinorAskResolverPath, []string{bin}, record.ExecPathInherited
	}, filepath.Join(bin, "mytool"), "mytool")
	m, err := (&machineOnce{stderr: io.Discard}).get()
	if err != nil {
		t.Fatal(err)
	}
	s := &rules.Service{Ledger: root, Anchor: anchor, Machine: m, Home: m.Home, PATH: os.Getenv("PATH")}
	for _, c := range []struct {
		name  string
		reads bool
		run   string // the run to save from (id: the plain one)
		names bool   // the proposal must name mytool, not give its path
	}{{"same", true, id, false}, {"quiet", false, id, false}, {"123", true, id, false}, {"null", true, id, false}, {"true", false, id, false},
		{"1e3", true, id, false}, {"named", true, named, true}, {"namedquiet", false, named, true}} {
		t.Run(c.name, func(t *testing.T) {
			id := c.run
			args := []string{"learn", id, "--save", c.name}
			if !c.reads {
				args = append(args, "--reads", "off")
			}
			code, _, errs := run(t, args...)
			file := filepath.Join(reg, "agents", c.name+".yaml")
			cli, err := os.ReadFile(file)
			if code != identity.ExitOK || err != nil {
				t.Fatalf("tego rules learn --save %s: exit %d, %v\n%s", c.name, code, err, errs)
			}
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}

			// The dashboard's plan and save are durable writes, and a disk whose journal stalls holds them in the kernel
			// for as long as it stalls, whatever else is true (gate 14: "this computer's disk did not finish writing in
			// time"). A small durable write made over and over in the same filesystem says whether the disk stalled
			// beside them: an independent measurement of the host. A refusal while it did is skipped, naming the
			// numbers; a refusal while the disk was quiet fails.
			endProbe := testutil.ProbeDurableWrites(t, t.TempDir(), testutil.DurableWrite)
			req := rules.NewReq{Dir: project, Name: c.name, FromRun: id, Registry: true, Reads: c.reads}
			p, err := s.PlanNew(t.Context(), req)
			var cr *rules.Created
			if err == nil && len(p.Problems) == 0 && p.OK && p.File == file {
				cr, err = s.CreateNew(t.Context(), req, p.Base)
			}
			stalled := endProbe()
			if (err != nil || cr == nil || cr.Path != file || !cr.Registry) && stalled >= testutil.StalledDisk {
				t.Skipf("the dashboard's plan or save was refused (%v) while the disk was stalled: a small durable write in the same filesystem took %v (limit %v)", err, stalled, testutil.StalledDisk)
			}
			if err != nil || p == nil || len(p.Problems) > 0 || !p.OK || p.File != file {
				t.Fatalf("the dashboard's plan: %v, %+v", err, p)
			}
			if cr == nil || cr.Path != file || !cr.Registry {
				t.Fatalf("the dashboard's save: %+v", cr)
			}
			dash, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}

			var leaks []string
			kept := strings.SplitAfter(string(cli), "\n")
			for i := 0; i < len(kept); i++ {
				if strings.HasPrefix(kept[i], "#   - leaks: ") {
					leaks = append(leaks, kept[i])
					kept = append(kept[:i], kept[i+1:]...)
					i--
				}
			}
			if len(leaks) != 1 {
				t.Errorf("the CLI's file has %d leaks lines, not one:\n%s", len(leaks), cli)
			}
			if want := strings.Join(kept, ""); string(dash) != want {
				t.Errorf("the two files differ past the leaks line:\n--- tego rules learn --save\n%s\n--- dashboard\n%s", want, dash)
			}
			if c.names && !strings.Contains(string(dash), "- \"mytool\"  # seen once") {
				t.Errorf("the saved file does not name the program by its name:\n%s", dash)
			}
			if !strings.Contains(string(dash), "\nname: \""+c.name+"\"\n") || strings.Contains(string(dash), "reads: on") != c.reads {
				t.Errorf("the saved file's name or reason block:\n%s", dash)
			}
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		})
	}
}
