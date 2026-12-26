// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"strings"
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

// Removing the delayed note leaves an otherwise silent root probe unexplained;
// printing it unconditionally adds output to every ordinary fast start.
func TestRunExplainsOnlyAStartupThatWaits(t *testing.T) {
	for _, tc := range []struct {
		name     string
		delay    time.Duration
		probeErr error
		wantCode int
		wantNote bool
	}{
		{"fast cached probe", 0, nil, identity.ExitOK, false},
		{"slow probe", 1100 * time.Millisecond, nil, identity.ExitOK, true},
		{"slow failing probe", 1100 * time.Millisecond, errors.New("probe refused"), identity.ExitLauncher, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			summaryHarness(t)
			probeMachine = func(context.Context, *config.Machine, backend.Tier) (*doctor.Report, error) {
				time.Sleep(tc.delay)
				if tc.probeErr != nil {
					return nil, tc.probeErr
				}
				return &doctor.Report{Tiers: backend.Probe{backend.TierLandlock: true}}, nil
			}
			startRun = func(context.Context, *agent.RuleTable, []string, tegoruntime.Deps) (tegoruntime.Result, error) {
				return tegoruntime.Result{ExitCode: identity.ExitOK, Reason: record.RunEndExit}, nil
			}
			code, stdout, stderr := run(t, "run", "testdata/minimal.yaml", "--offline", "--no-summary")
			if code != tc.wantCode {
				t.Fatalf("exit %d, want %d: %s", code, tc.wantCode, stderr)
			}
			if stdout != "" {
				t.Fatalf("startup diagnostic reached stdout: %q", stdout)
			}
			count := strings.Count(stderr, "[startup-wait]")
			if tc.wantNote && count != 1 || !tc.wantNote && count != 0 {
				t.Fatalf("wait notes=%d, wantNote=%v: %s", count, tc.wantNote, stderr)
			}
			if tc.probeErr != nil && !strings.Contains(stderr, "probe refused") {
				t.Fatalf("probe refusal lost: %s", stderr)
			}
		})
	}
}

// A cached probe can still be followed by expensive runtime program loads.
func TestRunExplainsWaitingForPrepareAfterACachedProbe(t *testing.T) {
	_, anchor := summaryHarness(t)
	startRun = func(_ context.Context, _ *agent.RuleTable, _ []string, deps tegoruntime.Deps) (tegoruntime.Result, error) {
		time.Sleep(1100 * time.Millisecond)
		if err := deps.Started(tegoruntime.StartedRun{ID: "r-00000000-000000000000a-outer0", Dir: anchor + ".run"}); err != nil {
			return tegoruntime.Result{}, err
		}
		return tegoruntime.Result{Reason: record.RunEndExit}, nil
	}
	code, stdout, stderr := run(t, "run", "testdata/minimal.yaml", "--offline", "--no-summary")
	if code != identity.ExitOK || stdout != "" || strings.Count(stderr, "[startup-wait]") != 1 {
		t.Fatalf("slow prepare: exit=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
}

func TestStartupWaitReasonKeepsTheRootTierExplanation(t *testing.T) {
	want := "the first root-tier run after a boot checks the kernel and loads programs, which can take ten seconds or more"
	for _, tier := range []backend.Tier{backend.TierCgroup, backend.TierBPFLSM} {
		if got := startupWaitReason(tier, true); got != want {
			t.Errorf("startupWaitReason(%s) = %q, want %q", tier, got, want)
		}
	}
}

// The boot sentence is said only for the first root-tier start of a boot; a later slow start gets the plain words.
func TestStartupWaitSaysBootOnlyForTheFirstRootStart(t *testing.T) {
	for _, tc := range []struct {
		name        string
		tier        backend.Tier
		kept, known bool
		want        string
	}{
		{"first start of the boot", backend.TierCgroup, false, true, "the first root-tier run after a boot"},
		{"a later start", backend.TierCgroup, true, true, "tier cgroup is taking longer than a second to prepare"},
		{"later start, bpflsm", backend.TierBPFLSM, true, true, "tier bpflsm is taking longer than a second to prepare"},
		{"directory unreadable", backend.TierBPFLSM, false, false, "tier bpflsm is taking longer than a second to prepare"},
		{"not a root tier", backend.TierLandlock, false, true, "tier landlock is taking longer than a second to prepare"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := rootProbeKept
			rootProbeKept = func() (bool, bool) { return tc.kept, tc.known }
			t.Cleanup(func() { rootProbeKept = prev })
			if got := startupWaitReason(tc.tier, firstRootStartOfBoot(tc.tier)); !strings.Contains(got, tc.want) {
				t.Errorf("reason = %q, want it to hold %q", got, tc.want)
			}
		})
	}
}

// A run pinned to tier landlock loads no root-tier program, so its wait note names landlock whatever the auto contract
// would have resolved to: the build of a root machine (a tagged build run as root, whose auto set tops at bpflsm) is
// described by the set, as the unprivileged gate cannot be root.
func TestRunWaitNoteNamesAPinnedLowerTier(t *testing.T) {
	for name, tiers := range map[string][]backend.Tier{
		"landlock build":      {backend.TierLandlock},
		"root tiers in build": {backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM},
	} {
		t.Run(name, func(t *testing.T) {
			buildsTiers(t, tiers...)
			_, anchor := summaryHarness(t)
			startRun = func(_ context.Context, _ *agent.RuleTable, _ []string, deps tegoruntime.Deps) (tegoruntime.Result, error) {
				started := time.Now()
				testutil.Eventually(t, func() bool { return time.Since(started) >= 1100*time.Millisecond }, "the startup wait threshold")
				if err := deps.Started(tegoruntime.StartedRun{ID: "r-00000000-000000000000a-outer0", Dir: anchor + ".run"}); err != nil {
					return tegoruntime.Result{}, err
				}
				return tegoruntime.Result{Reason: record.RunEndExit}, nil
			}
			code, _, stderr := run(t, "run", "testdata/minimal.yaml", "--offline", "--no-summary", "--tier", "landlock")
			if code != identity.ExitOK || !strings.Contains(stderr, "tier landlock") || strings.Contains(stderr, "first root-tier run") {
				t.Fatalf("wait note for a pinned landlock run: exit=%d stderr=%s", code, stderr)
			}
		})
	}
}

// A start callback is the boundary before the agent is released. Omitting the
// timer's stop there would put an unrelated startup note into a long agent run.
func TestRunWaitNoteEndsBeforeTheAgentStarts(t *testing.T) {
	_, anchor := summaryHarness(t)
	startRun = func(_ context.Context, _ *agent.RuleTable, _ []string, deps tegoruntime.Deps) (tegoruntime.Result, error) {
		if deps.Started != nil {
			if err := deps.Started(tegoruntime.StartedRun{ID: "r-00000000-000000000000a-outer0", Dir: anchor + ".run"}); err != nil {
				return tegoruntime.Result{}, err
			}
		}
		time.Sleep(1100 * time.Millisecond)
		return tegoruntime.Result{Reason: record.RunEndExit}, nil
	}
	code, stdout, stderr := run(t, "run", "testdata/minimal.yaml", "--offline", "--no-summary")
	if code != identity.ExitOK || stdout != "" || strings.Contains(stderr, "[startup-wait]") {
		t.Fatalf("startup note after agent release: exit=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
}

func TestRunCancelledWhileProbingPrintsNoWaitNote(t *testing.T) {
	summaryHarness(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	probeMachine = func(context.Context, *config.Machine, backend.Tier) (*doctor.Report, error) {
		cancel()
		time.Sleep(1100 * time.Millisecond)
		return nil, ctx.Err()
	}
	var stdout, stderr strings.Builder
	code := mainWith(ctx, []string{"tego", "run", "testdata/minimal.yaml", "--offline", "--no-summary"}, &stdout, &stderr, []Command{cmdRun()})
	if code != identity.ExitLauncher || stdout.Len() != 0 || strings.Contains(stderr.String(), "[startup-wait]") || !strings.Contains(stderr.String(), "interrupted before the agent started") {
		t.Fatalf("cancelled start: exit=%d stdout=%q stderr=%s", code, stdout.String(), stderr.String())
	}
}
