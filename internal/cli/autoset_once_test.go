// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/doctor"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestAutoRunProbesOnceForCompileAndSelection: a root auto run takes one probe, which decides both the tiers its
// contract is compiled for (a root tier whose checks failed is left out, and said once) and the tier it gets. The probe
// is not asked again by the selection, so an answer that changes between the two cannot compile the table below the
// tier the run gets.
func TestAutoRunProbesOnceForCompileAndSelection(t *testing.T) {
	requireLandlockABI(t)
	L, C, B := backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM
	autoTiersAre(t, doctor.AutoSet{Tiers: []backend.Tier{L, C, B}})
	var answers []backend.Probe // what each probe call answers, in order; the last repeats
	calls := 0
	prev := probeMachine
	probeMachine = func(context.Context, *config.Machine, backend.Tier) (*doctor.Report, error) {
		p := answers[min(calls, len(answers)-1)]
		calls++
		return &doctor.Report{Tiers: p}, nil
	}
	t.Cleanup(func() { probeMachine = prev })
	// The first probe fails tier cgroup, a second would pass it: the table must follow the first, and so must the run.
	answers = []backend.Probe{{L: true}, {L: true, C: true, B: true}}

	o := runOptions{once: &probeOnce{}}
	var said bytes.Buffer
	set := autoSetForRun(context.Background(), o, config.Builtin(), &agent.Contract{}, &said)
	if !slices.Equal(set.Tiers, []backend.Tier{L}) || !slices.Equal(set.ProbeFailed, []backend.Tier{C, B}) {
		t.Fatalf("compile's tier set %+v, want landlock alone with cgroup and bpflsm left out by their probe", set)
	}
	if n := strings.Count(said.String(), "left out of this run"); n != 1 || !strings.Contains(said.String(), "tier cgroup, bpflsm") ||
		!strings.Contains(said.String(), "lands at tier landlock") || !strings.Contains(said.String(), "tego machine check") {
		t.Errorf("the note said %d times:\n%s", n, said.String())
	}
	b, rt, _, code := selectBackend(context.Background(), o, config.Builtin(), autoTable(), &said)
	if b == nil || b.Tier() != L || rt.Tier != L {
		t.Fatalf("the run got %v at %v (exit %d), want landlock, the tier the compile's probe offered", b, rt, code)
	}
	if calls != 1 {
		t.Errorf("%d probes for one run, want 1", calls)
	}
}

// TestPinnedRunLoadsNoProbeAtCompile: a probe at compile belongs to an auto run that nothing else decides. A contract that
// pins a tier, --tier, a machine ceiling and --observe each get the preconditions' set and no probe, so a pinned landlock
// run loads no program at compile and a pinned root tier is not reported "not built" for a failed probe.
func TestPinnedRunLoadsNoProbeAtCompile(t *testing.T) {
	L, C, B := backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM
	autoTiersAre(t, doctor.AutoSet{Tiers: []backend.Tier{L, C, B}})
	calls := 0
	prev := probeMachine
	probeMachine = func(context.Context, *config.Machine, backend.Tier) (*doctor.Report, error) {
		calls++
		return &doctor.Report{Tiers: backend.Probe{L: true}}, nil
	}
	t.Cleanup(func() { probeMachine = prev })
	ceiling := config.Builtin()
	ceiling.Tier.Bounded, ceiling.Tier.Value = true, config.TierSetting{Tier: "landlock"}
	for _, c := range []struct {
		name string
		o    runOptions
		m    *config.Machine
		c    *agent.Contract
	}{
		{"contract pins landlock", runOptions{once: &probeOnce{}}, config.Builtin(), &agent.Contract{Tier: "landlock"}},
		{"contract pins cgroup", runOptions{once: &probeOnce{}}, config.Builtin(), &agent.Contract{Tier: "cgroup"}},
		{"--tier", runOptions{once: &probeOnce{}, tier: "landlock"}, config.Builtin(), &agent.Contract{}},
		{"--observe", runOptions{once: &probeOnce{}, observe: true}, config.Builtin(), &agent.Contract{}},
		{"machine ceiling", runOptions{once: &probeOnce{}}, ceiling, &agent.Contract{}},
		{"no probe slot (adopt)", runOptions{}, config.Builtin(), &agent.Contract{}},
	} {
		set := autoSetForRun(context.Background(), c.o, c.m, c.c, &bytes.Buffer{})
		if !slices.Equal(set.Tiers, []backend.Tier{L, C, B}) || len(set.ProbeFailed) != 0 {
			t.Errorf("%s: set %+v, want the preconditions' set untouched", c.name, set)
		}
	}
	if calls != 0 {
		t.Errorf("%d probes at compile for runs that no probe can change", calls)
	}
}

// probeCounter stubs the run's probe: it answers every call with probe and counts them.
func probeCounter(t *testing.T, probe backend.Probe) *int {
	t.Helper()
	calls := 0
	prev := probeMachine
	probeMachine = func(context.Context, *config.Machine, backend.Tier) (*doctor.Report, error) {
		calls++
		return &doctor.Report{Tiers: probe}, nil
	}
	t.Cleanup(func() { probeMachine = prev })
	return &calls
}

// planFor writes an auto contract and plans a run of it with the given options.
func planFor(t *testing.T, body string, o runOptions) (*plannedRun, int, string) {
	t.Helper()
	gcRoot(t)
	path := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(path, []byte("version: 0\nname: auto\ncommand: [/bin/true]\n"+body), 0o600); err != nil {
		t.Fatal(err)
	}
	o.contract, o.offline = path, true
	var said bytes.Buffer
	p, code := planRun(context.Background(), &o, &said)
	return p, code, said.String()
}

// TestAutoAskReadContractUnderAFailedRootProbeRuns is the case the probe exists for: root with sudo on a machine whose
// tier-cgroup checks fail, and an auto contract with fs.ask_read. Compiled for the preconditions' tiers it resolves to
// tier bpflsm, where the entry is refused [unenforced], and the run was refused at compile though it lands at landlock.
// The refusal is a finding held in a tier, so the run probes, once, and compiles again for the tier the probe leaves.
func TestAutoAskReadContractUnderAFailedRootProbeRuns(t *testing.T) {
	requireLandlockABI(t)
	autoTiersAre(t, doctor.AutoSet{Tiers: []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM}})
	calls := probeCounter(t, backend.Probe{backend.TierLandlock: true})
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, code, said := planFor(t, "fs:\n  ask_read: ["+strconv.Quote(secret)+"]\n", runOptions{})
	if p == nil {
		t.Fatalf("exit %d: the run was refused:\n%s", code, said)
	}
	if p.rt.Tier != backend.TierLandlock || *calls != 1 {
		t.Errorf("compiled at %s after %d probes, want landlock after one", p.rt.Tier, *calls)
	}
	if strings.Contains(said, "[unenforced]") || !strings.Contains(said, "left out of this run") {
		t.Errorf("the run said:\n%s", said)
	}
	// An error that holds in no tier alone is refused without a probe.
	*calls = 0
	if p, _, said := planFor(t, "fs:\n  write: [\"relative-is-fine-here\"]\nnet: {allow: [\"not a host\"]}\n", runOptions{}); p != nil || *calls != 0 {
		t.Errorf("a contract that is wrong at every tier was planned (%v) or probed (%d times):\n%s", p != nil, *calls, said)
	}
}

// TestPreflightRefusalPrecedesTheProbe: nothing is loaded into the kernel for a run a cheap check refuses. A --status-file in
// a folder that is not there is refused by preflightRun, and the probe an auto run takes comes after it.
func TestPreflightRefusalPrecedesTheProbe(t *testing.T) {
	requireLandlockABI(t)
	autoTiersAre(t, doctor.AutoSet{Tiers: []backend.Tier{backend.TierLandlock, backend.TierCgroup}})
	calls := probeCounter(t, backend.Probe{backend.TierLandlock: true})
	p, code, said := planFor(t, "", runOptions{statusFile: filepath.Join(t.TempDir(), "missing", "status.json")})
	if p != nil || code == identity.ExitOK {
		t.Fatalf("a --status-file in a missing folder was accepted (exit %d):\n%s", code, said)
	}
	if *calls != 0 {
		t.Errorf("%d probes ran before the refusal", *calls)
	}
	// The same run with a usable status file probes once and is recompiled at landlock.
	private := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	p, code, said = planFor(t, "net: {}\nenv: {pass: [PATH]}\n", runOptions{statusFile: filepath.Join(private, "status.json")})
	if p == nil || *calls != 1 || p.rt.Tier != backend.TierLandlock {
		t.Errorf("plan %v (exit %d) after %d probes, want a landlock plan after one:\n%s", p != nil, code, *calls, said)
	}
}

// TestLoweredRunPrintsOnlyItsTablesFindings: a run the probe lowers to landlock prints the findings of the table it runs
// with, once, and none of the root tier's table that was compiled first: that table says "best effort (host_sockets/root-tier)"
// and the like, which a run at landlock must not be told.
func TestLoweredRunPrintsOnlyItsTablesFindings(t *testing.T) {
	requireLandlockABI(t)
	autoTiersAre(t, doctor.AutoSet{Tiers: []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM}})
	probeCounter(t, backend.Probe{backend.TierLandlock: true})
	p, code, said := planFor(t, "", runOptions{})
	if p == nil || p.rt.Tier != backend.TierLandlock {
		t.Fatalf("plan %v (exit %d), want landlock:\n%s", p != nil, code, said)
	}
	if strings.Contains(said, "root-tier") || strings.Count(said, "left out of this run") != 1 {
		t.Errorf("the run printed the root tier's findings, or the note not once:\n%s", said)
	}
}

// TestRecompileKeepsTheCommandAsGiven: the table compiled again for the tiers the probe leaves is made from the same inputs as
// the first but the tier set, so a contract's own command is not granted as if the person had typed it after --.
func TestRecompileKeepsTheCommandAsGiven(t *testing.T) {
	requireLandlockABI(t)
	autoTiersAre(t, doctor.AutoSet{Tiers: []backend.Tier{backend.TierLandlock, backend.TierCgroup}})
	probeCounter(t, backend.Probe{backend.TierLandlock: true})
	var optionCounts []int // the compile options each compile of the run was given
	prev := compileRunContract
	compileRunContract = func(c *agent.Contract, m *config.Machine, opts ...agent.CompileOption) (*agent.RuleTable, []agent.Diagnostic, error) {
		optionCounts = append(optionCounts, len(opts))
		return prev(c, m, opts...)
	}
	t.Cleanup(func() { compileRunContract = prev })
	if p, code, said := planFor(t, "net: {}\nenv: {pass: [PATH]}\n", runOptions{}); p == nil {
		t.Fatalf("exit %d:\n%s", code, said)
	}
	if len(optionCounts) != 2 || optionCounts[0] != optionCounts[1] {
		t.Errorf("the compiles were given %v options: the recompile must differ from the first in the tier set alone (a granted command is one more option)", optionCounts)
	}
}

// TestPreflightRefusalPrecedesTheProbeOfATierHeldFailure: the command line's own refusals come before the probe a compile
// that failed on a tier-held finding takes: a bad --status-file is refused with no probe.
func TestPreflightRefusalPrecedesTheProbeOfATierHeldFailure(t *testing.T) {
	requireLandlockABI(t)
	autoTiersAre(t, doctor.AutoSet{Tiers: []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM}})
	calls := probeCounter(t, backend.Probe{backend.TierLandlock: true})
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, code, said := planFor(t, "fs:\n  ask_read: ["+strconv.Quote(secret)+"]\n",
		runOptions{statusFile: filepath.Join(t.TempDir(), "missing", "status.json")})
	if p != nil || code == identity.ExitOK || *calls != 0 {
		t.Errorf("plan %v exit %d after %d probes, want a refusal with none:\n%s", p != nil, code, *calls, said)
	}
}

// TestRootRunIsToldOfBasicAlone: a tego with every level gives root's run Plus or Max, so one with Basic alone says what
// the run got. Nobody else is told, nor is root where the level was named.
func TestRootRunIsToldOfBasicAlone(t *testing.T) {
	requireLandlockABI(t)
	probe, euid := probeMachine, processEUID
	t.Cleanup(func() { probeMachine, processEUID = probe, euid })
	probeMachine = func(context.Context, *config.Machine, backend.Tier) (*doctor.Report, error) {
		return &doctor.Report{Tiers: backend.Probe{backend.TierLandlock: true}}, nil
	}
	pinned := autoTable()
	pinned.Tier, pinned.Contract = backend.TierLandlock, &agent.Contract{Name: "a", Tier: "landlock"}
	basicOnly(t)
	const said = "tego run: note: this Tego has the Basic level only: a run started as root gets Basic too\n"
	for _, c := range []struct {
		name string
		uid  int
		o    runOptions
		rt   *agent.RuleTable
		want string
	}{
		{"root, no level named", 0, runOptions{}, autoTable(), said},
		{"a person", 1000, runOptions{}, autoTable(), ""},
		{"root, --tier", 0, runOptions{tier: "landlock"}, autoTable(), ""},
		{"root, a level in the rules", 0, runOptions{}, pinned, ""},
	} {
		processEUID = func() int { return c.uid }
		var stderr bytes.Buffer
		if b, _, _, _ := selectBackend(context.Background(), c.o, config.Builtin(), c.rt, &stderr); b == nil || b.Tier() != backend.TierLandlock || stderr.String() != c.want {
			t.Errorf("%s: level %v, stderr %q, want %q", c.name, b, stderr.String(), c.want)
		}
	}
}
