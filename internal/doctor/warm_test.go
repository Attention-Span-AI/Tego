// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestWarmOutcomes: Warm probes only when no answer is kept, and says what it found: warm, already warm, nothing to
// warm (no root tier), or a root tier whose answer was not kept.
func TestWarmOutcomes(t *testing.T) {
	for name, tc := range map[string]struct {
		before, after MachineAnswer
		tier          backend.Tier
		wantProbes    int
		want          WarmOutcome
	}{
		"kept by the probe":        {MachineAnswer{Readable: true, Shared: true}, MachineAnswer{Present: true}, backend.TierBPFLSM, 1, WarmDone},
		"already kept":             {MachineAnswer{Present: true}, MachineAnswer{Present: true}, backend.TierBPFLSM, 0, WarmAlready},
		"no root tier":             {MachineAnswer{Readable: true, Shared: true}, MachineAnswer{Readable: true, Shared: true}, backend.TierLandlock, 1, WarmNothing},
		"no tier at all":           {MachineAnswer{Readable: true, Shared: true}, MachineAnswer{Readable: true, Shared: true}, "", 1, WarmNothing},
		"a root tier, none kept":   {MachineAnswer{Readable: true, Shared: true}, MachineAnswer{Readable: true, Shared: true}, backend.TierCgroup, 1, WarmNotKept},
		"not shared (a bound set)": {MachineAnswer{Readable: true, Why: "this process does not hold every capability"}, MachineAnswer{Readable: true}, backend.TierBPFLSM, 0, WarmNotShared},
	} {
		probes := 0
		answer := tc.before
		w := warmer{
			read: func() MachineAnswer { return answer },
			probe: func(context.Context) (*Report, error) {
				probes++
				answer = tc.after
				return &Report{Tier: tc.tier}, nil
			},
		}
		res, err := w.warm(context.Background())
		if err != nil || res.Outcome != tc.want || probes != tc.wantProbes {
			t.Errorf("%s: outcome %q (want %q), probes %d (want %d), err %v", name, res.Outcome, tc.want, probes, tc.wantProbes, err)
		}
	}
}

// TestWarmReturnsAProbeFailure: a probe that was cut short (the context ended) keeps nothing and is an error, not a
// warm machine.
func TestWarmReturnsAProbeFailure(t *testing.T) {
	boom := errors.New("cancelled")
	w := warmer{
		read:  func() MachineAnswer { return MachineAnswer{Readable: true, Shared: true} },
		probe: func(context.Context) (*Report, error) { return nil, boom },
	}
	if _, err := w.warm(context.Background()); !errors.Is(err, boom) {
		t.Errorf("err = %v, want the probe's", err)
	}
}

// TestRunAfterWarmSkipsTheMachineHalfAndTrustsNoStaleOne: with the real cache, a run that starts after a warm answers
// the machine part from the kept answer (D7 is handed the cgroup rows alone and the plane is not probed); and when a
// setting that is part of the key has changed since the warm (ftrace here), the same run probes the machine part
// again. The warm probe is a root doctor's, which keeps the half exactly as `tego doctor` does.
func TestRunAfterWarmSkipsTheMachineHalfAndTrustsNoStaleOne(t *testing.T) {
	c, k := splitCache(t)
	w := warmer{
		read: func() MachineAnswer {
			_, _, ok := c.loadMachine(k.machine())
			return MachineAnswer{Readable: true, Shared: true, Present: ok}
		},
		probe: func(context.Context) (*Report, error) {
			n := &calls{}
			scope{root: true, checks: splitChecks(n), publish: c}.run(context.Background()).publishMachine(c, 0)
			return &Report{Tier: backend.TierBPFLSM}, nil
		},
	}
	res, err := w.warm(context.Background())
	if err != nil || res.Outcome != WarmDone {
		t.Fatalf("warm: %+v %v", res, err)
	}
	cgroupRows := map[string]bool{}
	for _, h := range cgroupHooks() {
		cgroupRows[h.Name] = true
	}
	_, n := runSplit(c, nil)
	if n.plane != 0 {
		t.Errorf("the plane was probed after a warm: %d", n.plane)
	}
	for _, call := range n.progCalls {
		for _, row := range call {
			if !cgroupRows[row] {
				t.Errorf("D7 was handed the machine row %q after a warm", row)
			}
		}
	}
	if again, err := w.warm(context.Background()); err != nil || again.Outcome != WarmAlready {
		t.Errorf("a second warm: %+v %v", again, err)
	}

	k.Ftrace = "0" // the machine changed after the warm
	_, n = runSplit(c, nil)
	machineRows := 0
	for _, call := range n.progCalls {
		for _, row := range call {
			if !cgroupRows[row] {
				machineRows++
			}
		}
	}
	if machineRows == 0 || n.plane == 0 {
		t.Errorf("a run trusted the warm answer after the key changed: machine rows %d, plane probes %d", machineRows, n.plane)
	}
}

// TestMachineAnswerLineBefore: doctor's line about the answer as it stood before its own probe says whether the machine
// was warm and by whom, and, when it was not, how to warm it; it is one line.
func TestMachineAnswerLineBefore(t *testing.T) {
	for name, tc := range map[string]struct {
		a    MachineAnswer
		want []string
	}{
		"warm":     {MachineAnswer{Readable: true, Shared: true, Present: true, AgeSeconds: 61, Writer: "doctor"}, []string{"before this check", "1m1s ago", "tego machine warm"}},
		"cold":     {MachineAnswer{Readable: true, Shared: true, Why: "none kept"}, []string{"before this check", "none kept", "tego machine warm", "tego-warm.service"}},
		"not root": {MachineAnswer{Why: "only root reads /run/tego"}, []string{"only root reads"}},
		"unshared": {MachineAnswer{Readable: true, Why: "no full capabilities"}, []string{"not shared"}},
	} {
		line := tc.a.LineBefore()
		if strings.Contains(line, "\n") {
			t.Errorf("%s: %q is not one line", name, line)
		}
		for _, w := range tc.want {
			if !strings.Contains(line, w) {
				t.Errorf("%s: %q lacks %q", name, line, w)
			}
		}
	}
}
