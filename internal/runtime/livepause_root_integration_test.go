// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestRootPauseAndResumeAtTheRootTiers is `tego pause` and `tego resume` of a live run launched by root at tier cgroup
// and at tier bpflsm, through the real binary: the run's heartbeat stops while it is paused and carries on after the
// resume, and the ledger holds the pause and resume lines. TestIntegrationPauseWaitsForAnAnsweredAsk and
// TestIntegrationPauseBusyHeldReads pin tier landlock, where the run's cgroup is the delegated one a user's manager
// gives; a root launcher makes its own scope.
func TestRootPauseAndResumeAtTheRootTiers(t *testing.T) {
	needRootLauncher(t)
	bin := tegoBPFBinary(t)
	for _, tier := range rootTiers {
		t.Run(tier, func(t *testing.T) {
			s := pauseScene(t, func(string) string { return "" },
				"#!/bin/sh\n"+
					"i=0\n"+
					"while [ ! -e out/stop ]; do i=$((i+1)); echo $i >> out/n; sleep 0.1; done\n")
			s.bin = bin
			pinTier(t, s, tier)
			requireRootTier(t, s.tego(t, "doctor", "--require", tier), tier)

			run, dir := s.start(t)
			id := filepath.Base(dir)
			testutil.Eventually(t, func() bool { return s.beats() > 0 }, "the agent to start its heartbeat")

			// A pause the launcher could not confirm at once is retried by it (pauseRetryFirst): either way the run's
			// pause lines end with run-paused, and that is what the wait reads.
			out, code := s.try(t, "pause", id)
			if code != 0 && !strings.Contains(out, "could not freeze the run yet") {
				t.Fatalf("tego pause at tier %s: exit %d\n%s", tier, code, out)
			}
			waitWhy(t, dir, record.GapRunPaused)
			// The pause is confirmed, so the run is frozen: the last beat may land as it freezes, and none comes after.
			frozen := -1
			testutil.Eventually(t, func() bool { n := s.beats(); same := n == frozen; frozen = n; return same }, "the heartbeat to stop")
			testutil.Never(t, func() bool { return s.beats() != frozen }, time.Second, "the agent to write a beat while paused at tier "+tier)

			if out, code := s.try(t, "resume", id); code != 0 || !strings.Contains(out, "resumed (line #") {
				t.Fatalf("tego resume at tier %s: exit %d\n%s", tier, code, out)
			}
			testutil.Eventually(t, func() bool { return s.beats() >= frozen+5 }, "the heartbeat to carry on after the resume")
			if err := os.WriteFile(filepath.Join(s.f.out, "stop"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			evs := s.finish(t, run, dir)
			if got := runStartPayload(t, evs).Tier; got != tier {
				t.Errorf("the run's tier is %q, want %q", got, tier)
			}
			whys := controlWhys(t, dir)
			if len(whys) < 2 || whys[len(whys)-2] != record.GapRunPaused || whys[len(whys)-1] != record.GapRunResumed ||
				slices.Contains(whys[:len(whys)-2], record.GapRunResumed) {
				t.Errorf("pause lines %v, want run-paused then run-resumed at the end", whys)
			}
		})
	}
}

// TestRootPauseManyCyclesAtTierCgroup is TestIntegrationPauseManyCycles's held-read agent under a root launcher at tier
// cgroup, where the agent's opens also wait for the fanotify listener: every pause confirmed, the agent
// seeing no failed call, nothing orphaned.
func TestRootPauseManyCyclesAtTierCgroup(t *testing.T) {
	needRootLauncher(t)
	const tier = "cgroup"
	s := pauseScene(t, func(string) string { return "  reads: held\n" }, heldReadsScript)
	s.bin = tegoBPFBinary(t)
	pinTier(t, s, tier)
	requireRootTier(t, s.tego(t, "doctor", "--require", tier), tier)
	rounds := cyclesFromEnv(t)
	run, dir := startPauseScene(t, s)
	res := pauseCycles(t, s, dir, rounds)
	t.Logf("%d cycles at tier %s: %s", rounds, tier, res)
	stopAndAssert(t, s, run, dir, rounds, res)
}
