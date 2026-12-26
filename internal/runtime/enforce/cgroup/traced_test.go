// SPDX-License-Identifier: AGPL-3.0-only

package cgroup

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// TestPrepareRefusesAListenerRunUnderATracer is §6 E40 under a tracer that started tego (`strace -f tego run`): the
// listener would answer for every open on its marked mounts while the tracer stops its threads, so Prepare refuses
// before it loads anything, and the refusal names the tracer and what to do. A failed read refuses too; an untraced
// run is prepared.
func TestPrepareRefusesAListenerRunUnderATracer(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		tracer  func() (int, int, error)
		refused bool
		says    []string
	}{
		{"traced", func() (int, int, error) { return 4242, 4243, nil }, true,
			[]string{"process 4242 traces its thread 4243", "trace the agent in the run", "tier: landlock in the contract"}},
		{"unreadable", func() (int, int, error) { return 0, 0, errors.New("no /proc") }, true,
			[]string{"no /proc", "cannot tell"}},
		{"untraced", func() (int, int, error) { return 0, 0, nil }, false, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var loads atomic.Int32
			f := newFixture(t, func(o *Options) {
				o.tracer = c.tracer
				load := o.newKernel
				o.newKernel = func(ctx context.Context, h *Handle) (kernel, error) {
					loads.Add(1)
					return load(ctx, h)
				}
			})
			h, err := f.backend.Prepare(context.Background(), f.table, f.run)
			if h != nil {
				t.Cleanup(func() {
					if err := h.Close(); err != nil {
						t.Error(err)
					}
				})
			}
			if !c.refused {
				if err != nil || h == nil {
					t.Fatalf("an untraced listener run must be prepared: a handle %v, error %v", h != nil, err)
				}
				return
			}
			if !errors.Is(err, ErrListenerTraced) || h != nil {
				t.Fatalf("Prepare = %v, a handle %v; want ErrListenerTraced and no handle", err, h != nil)
			}
			for _, s := range c.says {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("the refusal does not say %q: %v", s, err)
				}
			}
			if n := loads.Load(); n != 0 {
				t.Errorf("the refused run loaded the kernel half %d times, want none", n)
			}
		})
	}
}

// TestPrepareLeavesATracedRunWithNoMarkAlone: a run the listener marks no mount for holds no open of anyone, so a
// tracer is no hazard there and the run is prepared.
func TestPrepareLeavesATracedRunWithNoMarkAlone(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(o *Options) {
		o.tracer = func() (int, int, error) { return 4242, 4243, nil }
	})
	rt := *f.table
	rt.FS = slices.DeleteFunc(slices.Clone(rt.FS), func(r agent.FSRule) bool { return r.Kind == agent.FSDenyRead })
	rt.NameDeny = nil
	rt.Exec = nil
	contract := agent.Contract{}
	if rt.Contract != nil {
		contract = *rt.Contract
	}
	contract.Exec = nil
	rt.Contract = &contract
	h, err := f.backend.Prepare(context.Background(), &rt, f.run)
	if err != nil || h == nil {
		t.Fatalf("Prepare = %v, a handle %v; want a prepared run", err, h != nil)
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	if h.fan != nil {
		t.Fatalf("the run has a listener with marks %v; the test needs a run with no marked mount", h.fan.marks)
	}
}

// TestArmRefusesATracerThatCameAfterPrepare: a tracer that attaches between Prepare and the arming point (strace -p,
// gdb -p) is read again before the group's first mark, so no mark is placed and this process is not armed.
func TestArmRefusesATracerThatCameAfterPrepare(t *testing.T) {
	t.Parallel()
	var attached atomic.Bool
	f := newFixture(t, func(o *Options) {
		o.tracer = func() (int, int, error) {
			if attached.Load() {
				return 4242, 4244, nil
			}
			return 0, 0, nil
		}
	})
	h, err := f.backend.Prepare(context.Background(), f.table, f.run)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	if h.fan == nil {
		t.Fatal("the fixture's run has no listener; the test needs one")
	}
	attached.Store(true)
	err = h.Arm()
	if !errors.Is(err, ErrListenerTraced) || !strings.Contains(err.Error(), "process 4242 traces its thread 4244") {
		t.Fatalf("Arm = %v, want ErrListenerTraced naming the tracer", err)
	}
	h.fan.mu.Lock()
	marks, armed := len(h.fan.marks), h.fan.disarm != nil
	h.fan.mu.Unlock()
	if marks != 0 || armed {
		t.Fatalf("after the refusal the group holds %d marks and armed=%v, want none and false", marks, armed)
	}
}
