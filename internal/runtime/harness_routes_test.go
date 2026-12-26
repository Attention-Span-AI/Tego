// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/source"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/harness"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// fakeForwarder is a fakeLoopback that serves models[] entries, as the forwarder does.
type fakeForwarder struct {
	fakeLoopback
	listeners []source.ModelListener
}

func (s *fakeForwarder) ModelListeners() []source.ModelListener { return s.listeners }

// TestProvisionerIsToldTheForwardersListeners: a harness that reads no base-URL variable (Pi) takes its model route from
// the provision, so the launcher tells the provisioner each models[] entry with its listener's URL (harness.Run.Models),
// an entry of a provider that has no variable included. A run with no forwarder has none.
func TestProvisionerIsToldTheForwardersListeners(t *testing.T) {
	compiled := tableFor(harnessContract(harness.Pi, nil))
	p := &fakeProvisioner{}
	r := harnessRunner(t, compiled, []string{"/bin/sh"}, p)
	r.deps.Capture = []source.Source{&plainSource{name: "uprobe"}, &fakeForwarder{listeners: []source.ModelListener{
		{Model: agent.ModelEndpoint{Provider: "anthropic", Host: "api.anthropic.com", Port: 443}, URL: "http://127.0.0.1:4010"},
		{Model: agent.ModelEndpoint{Provider: "mistral", Host: "api.mistral.ai", Port: 443}, URL: "http://127.0.0.1:4011"},
	}}}
	if err := r.provisionHarness(); err != nil {
		t.Fatal(err)
	}
	want := []harness.ModelListener{
		{Provider: "anthropic", Host: "api.anthropic.com", Port: 443, URL: "http://127.0.0.1:4010"},
		{Provider: "mistral", Host: "api.mistral.ai", Port: 443, URL: "http://127.0.0.1:4011"},
	}
	if got := p.runs[0].Models; !slices.Equal(got, want) {
		t.Errorf("the provisioner was told the listeners %v, want %v", got, want)
	}

	q := &fakeProvisioner{}
	plain := harnessRunner(t, compiled, []string{"/bin/sh"}, q)
	if err := plain.provisionHarness(); err != nil {
		t.Fatal(err)
	}
	if got := q.runs[0].Models; got != nil {
		t.Errorf("a run with no forwarder told the provisioner the listeners %v", got)
	}
}

// TestARunWithAnUnroutedPiSaysSo: a Pi run whose forwarder has a listener and whose extension carries no route to it
// writes gap what=capture why=pi-unrouted binary=pi after run_start; one with a route, one that calls no model, one with
// no listener and a run of another harness write none.
func TestARunWithAnUnroutedPiSaysSo(t *testing.T) {
	listener := []source.ModelListener{{Model: agent.ModelEndpoint{Provider: "anthropic", Host: "api.anthropic.com", Port: 443}, URL: "http://127.0.0.1:4010"}}
	denied := &agent.ExecSection{Allow: []string{"/bin/sh"}}
	for _, tc := range []struct {
		name      string
		h         harness.Name
		prov      harness.Provision
		noDir     bool
		listeners []source.ModelListener
		exec      *agent.ExecSection
		want      bool
	}{
		{name: "a route", h: harness.Pi, prov: harness.Provision{Routes: []string{"anthropic"}}, listeners: listener},
		{name: "a route and an entry without one", h: harness.Pi, prov: harness.Provision{Routes: []string{"anthropic"}, Unrouted: []string{"x"}}, listeners: listener},
		{name: "a command that calls no model", h: harness.Pi, listeners: listener},
		{name: "no forwarder", h: harness.Pi, noDir: true},
		{name: "another harness", h: harness.ClaudeCode, noDir: true, listeners: listener},
		{name: "no runtime directory", h: harness.Pi, noDir: true, listeners: listener, want: true},
		{name: "no route for any entry", h: harness.Pi, prov: harness.Provision{Unrouted: []string{"x"}}, listeners: listener, want: true},
		{name: "a hook the exec rules do not admit", h: harness.Pi, exec: denied, listeners: listener, want: true,
			prov: harness.Provision{Routes: []string{"anthropic"}, Hook: &harness.Hook{Argv: []string{"/nonexistent/tego", "hook"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := harnessRunner(t, tableFor(harnessContract(tc.h, tc.exec)), []string{"/bin/sh"}, &fakeProvisioner{p: tc.prov})
			if tc.noDir {
				r.reasonFile = "" // as a root launcher's
			}
			if tc.listeners != nil {
				r.deps.Capture = []source.Source{&fakeForwarder{listeners: tc.listeners}}
			}
			if err := r.provisionHarness(); err != nil {
				t.Fatal(err)
			}
			r.queue = NewQueue(8)
			r.emitPiUnroutedGap()
			r.queue.Close()
			var got []record.GapPayload
			for ev := range r.queue.C() {
				var p record.GapPayload
				if ev.Kind != record.KindGap || ev.DecodePayload(&p) != nil {
					t.Fatalf("queued %s", ev.Kind)
				}
				got = append(got, p)
			}
			var want []record.GapPayload
			if tc.want {
				want = []record.GapPayload{{What: record.GapCapture, Why: GapPiUnrouted, Binary: "pi"}}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("gaps %+v, want %+v (harness %+v)", got, want, r.harness.start)
			}
		})
	}
}

// TestARunWarnsOfModelCallsWithNoRoute: each sentence a provision has about model calls with no way to the forwarder is
// printed where the person sees it, under its own code, and the run goes on provisioned.
func TestARunWarnsOfModelCallsWithNoRoute(t *testing.T) {
	compiled := tableFor(harnessContract(harness.Pi, nil))
	p := &fakeProvisioner{p: harness.Provision{Unrouted: []string{"the calls of one", "the calls of two"}}}
	r := harnessRunner(t, compiled, []string{"/bin/sh"}, p)
	var warned []string
	r.deps.Warn = func(code, what string) { warned = append(warned, code+": "+what) }
	if err := r.provisionHarness(); err != nil {
		t.Fatal(err)
	}
	want := []string{"harness-model-unrouted: the calls of one", "harness-model-unrouted: the calls of two"}
	if !slices.Equal(warned, want) || !r.harness.start.Provisioned {
		t.Errorf("warned %q (provisioned %v), want %q", warned, r.harness.start.Provisioned, want)
	}
}
