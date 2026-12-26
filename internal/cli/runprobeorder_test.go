// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/doctor"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// An auto run that a root tier is open to takes its probe while the run is planned (autoSetForRun), where a normal
// user's run takes it later, at the selection. The three tests below describe that run to a test binary that is not
// root (autoTiersAre), so the order of the plan's steps is held on every machine and not only in the root suites,
// where TestRunChecksTheAnchorBeforeProbing, TestRunClosesTheStatusPrecheckBeforeProbing and
// TestRunExplainsOnlyAStartupThatWaits met it first.
func rootTierOpen(t *testing.T) {
	t.Helper()
	autoTiersAre(t, doctor.AutoSet{Tiers: []backend.Tier{backend.TierLandlock, backend.TierCgroup}})
}

// TestAnAutoRunChecksTheAnchorBeforeItsProbe: an anchor that cannot be used refuses the run before anything is
// loaded into the kernel, also when the probe is the plan's own.
func TestAnAutoRunChecksTheAnchorBeforeItsProbe(t *testing.T) {
	summaryHarness(t)
	rootTierOpen(t)
	anchorPath = func(*config.Machine) (string, error) { return "", errors.New("anchor is unavailable") }
	probes, starts := 0, 0
	probeMachine = func(context.Context, *config.Machine, backend.Tier) (*doctor.Report, error) {
		probes++
		return &doctor.Report{Tiers: backend.Probe{backend.TierLandlock: true}}, nil
	}
	startRun = func(context.Context, *agent.RuleTable, []string, tegoruntime.Deps) (tegoruntime.Result, error) {
		starts++
		return tegoruntime.Result{}, nil
	}
	code, stdout, stderr := run(t, "run", "testdata/minimal.yaml", "--offline", "--no-summary")
	if code != identity.ExitLauncher || stdout != "" || !strings.Contains(stderr, "chain anchor: anchor is unavailable") || probes != 0 || starts != 0 {
		t.Fatalf("anchor refusal: exit=%d probes=%d starts=%d stdout=%q stderr=%s", code, probes, starts, stdout, stderr)
	}
}

// TestAnAutoRunTakesAFailedProbeOnce: a probe that fails is the run's answer. The selection reports it and does not
// probe again, which on a real machine is the same ten seconds a second time before the same refusal.
func TestAnAutoRunTakesAFailedProbeOnce(t *testing.T) {
	summaryHarness(t)
	rootTierOpen(t)
	probes, starts := 0, 0
	probeMachine = func(context.Context, *config.Machine, backend.Tier) (*doctor.Report, error) {
		probes++
		return nil, errors.New("machine tier unavailable")
	}
	startRun = func(context.Context, *agent.RuleTable, []string, tegoruntime.Deps) (tegoruntime.Result, error) {
		starts++
		return tegoruntime.Result{}, nil
	}
	code, stdout, stderr := run(t, "run", "testdata/minimal.yaml", "--offline", "--no-summary")
	if code != identity.ExitLauncher || stdout != "" || probes != 1 || starts != 0 ||
		strings.Count(stderr, "machine tier unavailable") != 1 || !strings.Contains(stderr, "["+backend.CodeTierUnavailable+"]") {
		t.Fatalf("probe refusal: exit=%d probes=%d starts=%d stdout=%q stderr=%s", code, probes, starts, stdout, stderr)
	}
}

// TestAnAutoRunExplainsAProbeThatWaits: the note for a start that waits covers the plan's own probe, once, whether the
// probe then passes or fails. The probe here returns only after the note is written, so nothing is timed.
func TestAnAutoRunExplainsAProbeThatWaits(t *testing.T) {
	for _, tc := range []struct {
		name     string
		probeErr error
		wantCode int
	}{
		{"the probe passes", nil, identity.ExitOK},
		{"the probe fails", errors.New("probe refused"), identity.ExitLauncher},
	} {
		t.Run(tc.name, func(t *testing.T) {
			summaryHarness(t)
			rootTierOpen(t)
			said := make(chan struct{})
			var once sync.Once
			prevAfter, prevSaid := startupWaitAfter, startupWaitSaid
			startupWaitAfter, startupWaitSaid = time.Millisecond, func() { once.Do(func() { close(said) }) }
			t.Cleanup(func() { startupWaitAfter, startupWaitSaid = prevAfter, prevSaid })
			probes, unexplained := 0, false
			probeMachine = func(context.Context, *config.Machine, backend.Tier) (*doctor.Report, error) {
				probes++
				select {
				case <-said:
				case <-time.After(testutil.TimeLeft(t)):
					unexplained = true
				}
				if tc.probeErr != nil {
					return nil, tc.probeErr
				}
				return &doctor.Report{Tiers: backend.Probe{backend.TierLandlock: true}}, nil
			}
			startRun = func(context.Context, *agent.RuleTable, []string, tegoruntime.Deps) (tegoruntime.Result, error) {
				return tegoruntime.Result{ExitCode: identity.ExitOK, Reason: record.RunEndExit}, nil
			}
			code, stdout, stderr := run(t, "run", "testdata/minimal.yaml", "--offline", "--no-summary")
			if unexplained {
				t.Fatalf("the plan's probe waited and no note was written: %s", stderr)
			}
			if code != tc.wantCode || stdout != "" || probes != 1 {
				t.Fatalf("exit=%d, want %d; probes=%d, want 1; stdout=%q stderr=%s", code, tc.wantCode, probes, stdout, stderr)
			}
			if n := strings.Count(stderr, "["+codeStartupWait+"]"); n != 1 {
				t.Fatalf("%d wait notes, want 1: %s", n, stderr)
			}
			if tc.probeErr != nil && strings.Count(stderr, "probe refused") != 1 {
				t.Fatalf("the probe's refusal is not said once: %s", stderr)
			}
		})
	}
}

// TestAKeptProbeAnswersOnlyItsOwnReach: the plan's answer, a report or a failure, is the selection's only when the
// selection asks at the same reach; at another it probes for itself.
func TestAKeptProbeAnswersOnlyItsOwnReach(t *testing.T) {
	failed := errors.New("probe refused")
	rep := &doctor.Report{Tiers: backend.Probe{backend.TierLandlock: true}}
	for _, tc := range []struct {
		name     string
		once     *probeOnce
		reach    backend.Tier
		wantRep  *doctor.Report
		wantTook bool
		wantErr  error
	}{
		{"no plan", nil, backend.TierCgroup, nil, false, nil},
		{"no probe taken", &probeOnce{}, backend.TierLandlock, nil, false, nil},
		{"a report at this reach", &probeOnce{reach: backend.TierCgroup, rep: rep}, backend.TierCgroup, rep, true, nil},
		{"a failure at this reach", &probeOnce{reach: backend.TierCgroup, err: failed}, backend.TierCgroup, nil, true, failed},
		{"a report at another reach", &probeOnce{reach: backend.TierCgroup, rep: rep}, backend.TierBPFLSM, nil, false, nil},
		{"a failure at another reach", &probeOnce{reach: backend.TierCgroup, err: failed}, backend.TierLandlock, nil, false, nil},
	} {
		got, took, err := tc.once.taken(tc.reach)
		if got != tc.wantRep || took != tc.wantTook || !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
			t.Errorf("%s: taken = (%v, %v, %v), want (%v, %v, %v)", tc.name, got, took, err, tc.wantRep, tc.wantTook, tc.wantErr)
		}
	}
}

// TestPlanningAloneArmsNoNote: the note's timer belongs to a run (runRun). A plan made without one, as the tests of
// the plan make it, arms none, so nothing is written a second after such a test has returned.
func TestPlanningAloneArmsNoNote(t *testing.T) {
	requireLandlockABI(t)
	rootTierOpen(t)
	calls := probeCounter(t, backend.Probe{backend.TierLandlock: true})
	said := make(chan struct{})
	var once sync.Once
	prevAfter, prevSaid := startupWaitAfter, startupWaitSaid
	startupWaitAfter, startupWaitSaid = 0, func() { once.Do(func() { close(said) }) }
	t.Cleanup(func() { startupWaitAfter, startupWaitSaid = prevAfter, prevSaid })
	p, code, out := planFor(t, "", runOptions{})
	if p == nil || *calls != 1 {
		t.Fatalf("plan %v (exit %d) after %d probes, want a plan after one:\n%s", p != nil, code, *calls, out)
	}
	// A timer armed with no delay has run by the time a second one, armed after it, has: wait for that one.
	later := make(chan struct{})
	time.AfterFunc(0, func() { close(later) })
	<-later
	select {
	case <-said:
		t.Fatal("a plan made without a run armed the note for a start that waits")
	default:
	}
}
