// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// unboundedFindings is the limits-unbounded findings of a compile of the contract text under the machine.
func unboundedFindings(t *testing.T, f *fixture, m *config.Machine, text string) ([]Diagnostic, *RuleTable) {
	t.Helper()
	rt, ds, err := Compile(f.load(text), m, f.opts()...)
	if err != nil {
		t.Fatalf("compile: %v\n%s", err, render(ds))
	}
	var out []Diagnostic
	for _, d := range ds {
		if d.Code == CodeLimitsUnbounded {
			out = append(out, d)
		}
	}
	return out, rt
}

// TestNoProcessOrMemoryCapIsSaid: a contract with neither limits.pids nor limits.memory, and no machine ceiling for
// them, gets one limits-unbounded warning that changes no rule and does not stop the run (compile returns no error and
// the table has no cap); a contract with either cap, or a machine ceiling for either, gets none. The finding is
// informational: `tego run` prints it only under -v.
func TestNoProcessOrMemoryCapIsSaid(t *testing.T) {
	const head = "version: 0\nname: a\ncommand: [python]\n"
	for _, tc := range []struct {
		name, limits string
		ceiling      bool
		want         int
	}{
		{"no limits section", "", false, 1},
		{"limits without pids or memory", "limits: {wall: 1h, repeats: 5}\n", false, 1},
		{"pids only", "limits: {pids: 512}\n", false, 0},
		{"memory only", "limits: {memory: 2GiB}\n", false, 0},
		{"both", "limits: {pids: 4096, memory: 12GiB}\n", false, 0},
		{"a machine ceiling for pids", "", true, 0},
		{"a machine ceiling for memory", "", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			m := *f.machine // the fixture's machine bounds both; a real one's built-in ceilings do not
			m.Limits.Pids, m.Limits.Memory = config.Ceiling[int]{}, config.Ceiling[config.ByteSize]{}
			if tc.ceiling {
				m.Limits.Pids = config.Ceiling[int]{Value: 4096, Bounded: true}
			}
			if tc.name == "a machine ceiling for memory" {
				m.Limits.Memory = config.Ceiling[config.ByteSize]{Value: 8 << 30, Bounded: true}
			}
			got, rt := unboundedFindings(t, f, &m, head+tc.limits)
			if len(got) != tc.want {
				t.Fatalf("%d limits-unbounded findings, want %d", len(got), tc.want)
			}
			for _, d := range got {
				if d.IsError() || !d.Informational() || d.Class() != SeverityWarning || !strings.Contains(d.Fix, "pids") || !strings.Contains(d.Fix, "memory") {
					t.Errorf("the finding %+v: want an informational warning whose fix names pids and memory", d)
				}
			}
			if tc.want == 1 && (rt.Limits.Bounded(BudgetPids) || rt.Limits.Bounded(BudgetMemory)) {
				t.Errorf("the warning must add no cap: %+v", rt.Limits)
			}
		})
	}
}

// TestObserveSaysNothingOfMissingCaps: a run that only records applies no limit, so a contract with no caps compiled for
// it gets no limits-unbounded finding.
func TestObserveSaysNothingOfMissingCaps(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	m := *f.machine
	m.Limits.Pids, m.Limits.Memory = config.Ceiling[int]{}, config.Ceiling[config.ByteSize]{}
	for _, observe := range []bool{false, true} {
		opts := f.opts()
		if observe {
			opts = append(opts, WithObserve())
		}
		_, ds, err := Compile(f.load("version: 0\nname: a\ncommand: [python]\n"), &m, opts...)
		if err != nil {
			t.Fatalf("observe %v: %v\n%s", observe, err, render(ds))
		}
		if got := hasCode(ds, CodeLimitsUnbounded); got == observe {
			t.Errorf("observe %v: limits-unbounded present = %v, want %v", observe, got, !observe)
		}
	}
}
