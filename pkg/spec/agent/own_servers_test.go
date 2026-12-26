// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestOwnServersKey: net.own_servers is off unless the contract says true, takes true or false alone, holds at tier
// landlock and at no other, and is said to do nothing at each root tier the run may be given (ADR 0206).
func TestOwnServersKey(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	f := newFixture(t)
	for _, tc := range []struct {
		yaml string
		want bool
	}{
		{"", false},
		{"net: {}\n", false},
		{"net: {own_servers: false}\n", false},
		{"net: {own_servers: true}\n", true},
		{"net: {own_servers: true, listen: [\"tcp://127.0.0.1:8080\"]}\n", true},
	} {
		rt, ds := f.compile(f.load(head+tc.yaml), WithTiers(backend.TierLandlock))
		if rt.OwnServers != tc.want || rt.OwnServersAt(backend.TierLandlock) != tc.want {
			t.Errorf("%q: own servers %v, held at landlock %v, want %v", tc.yaml, rt.OwnServers, rt.OwnServersAt(backend.TierLandlock), tc.want)
		}
		for _, tier := range []backend.Tier{backend.TierObserve, backend.TierCgroup, backend.TierBPFLSM} {
			if rt.OwnServersAt(tier) {
				t.Errorf("%q: held at tier %s", tc.yaml, tier)
			}
		}
		if strings.Contains(render(ds), "net.own_servers") {
			t.Errorf("%q: a run that can only be given tier landlock is warned:\n%s", tc.yaml, render(ds))
		}
	}
	if (*RuleTable)(nil).OwnServersAt(backend.TierLandlock) {
		t.Error("no table holds it")
	}

	for net, want := range map[string]string{
		"net: {own_servers: 1}\n":                "own_servers",
		"net: {mode: open, own_servers: true}\n": "so it takes no other net: key",
	} {
		path := filepath.Join(f.project, "refused.yaml")
		f.file(path, head+net, 0o644)
		if _, ds, err := Load(path, f.profiles()); err == nil || !strings.Contains(render(ds), want) {
			t.Errorf("%q: %v, want a refusal that says %q:\n%s", net, err, want, render(ds))
		}
	}

	roots := WithTiers(backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM)
	const none = "net.own_servers: true has no effect at tier cgroup"
	_, ds := f.compile(f.load(head+"tier: cgroup\nnet: {own_servers: true}\n"), roots)
	if !strings.Contains(render(ds), none) || !hasCode(ds, CodeUnenforced) {
		t.Errorf("a run at tier cgroup must be told %q:\n%s", none, render(ds))
	}
	if _, ds = f.compile(f.load(head+"tier: cgroup\nnet: {}\n"), roots); strings.Contains(render(ds), "own_servers") {
		t.Errorf("without the key nothing is said of it:\n%s", render(ds))
	}
}

// TestOwnServersMerge: over extends the key merges as host_sockets does (ADR 0070): a profile's true is ignored with a
// warning at its line, and the top-level contract's own value holds over a profile's.
func TestOwnServersMerge(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	path := filepath.Join(f.project, "agent.yaml")
	load := func(profile, net string) (*Contract, []Diagnostic) {
		t.Helper()
		src := writeProfile(t, f, "base", profile)
		f.file(path, "version: 0\nname: a\nextends: base\ncommand: [python]\n"+net, 0o644)
		c, ds, err := Load(path, src)
		if err != nil {
			t.Fatalf("load: %v\n%s", err, render(ds))
		}
		return c, ds
	}
	c, ds := load("net: {own_servers: true, allow: [\"192.0.2.1:443\"]}\n", "")
	if c.Net == nil || c.Net.OwnServers || !hasCode(ds, CodeProfileCannotLoosen) {
		t.Errorf("a profile's own_servers: true must be ignored and warned:\n%s", render(ds))
	}
	c, ds = load("net: {own_servers: false}\n", "net: {own_servers: true}\n")
	if c.Net == nil || !c.Net.OwnServers || hasCode(ds, CodeProfileCannotLoosen) {
		t.Errorf("the top-level contract's own_servers: true holds:\n%s", render(ds))
	}
	c, _ = load("net: {own_servers: true}\n", "net: {own_servers: false}\n")
	if c.Net == nil || c.Net.OwnServers {
		t.Error("the top-level contract's own_servers: false holds")
	}
}

// TestOwnServersPrinted: the compiled table's listing names the key, and says so where the run's tier does not hold it.
func TestOwnServersPrinted(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	show := func(yaml string, opts ...CompileOption) string {
		rt, _ := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\n"+yaml), opts...)
		var b bytes.Buffer
		if err := PrintRuleTable(&b, rt); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	if got := show("net: {}\n"); strings.Contains(got, "own_servers") {
		t.Errorf("without the key:\n%s", got)
	}
	roots := WithTiers(backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM)
	const servers = "at tier landlock the agent's own TCP servers on this computer"
	for _, tiers := range []CompileOption{roots, WithTiers(backend.TierLandlock)} {
		if got := show("net: {own_servers: true}\n", tiers); !strings.Contains(got, servers) {
			t.Errorf("with the key:\n%s", got)
		}
	}
	if got := show("tier: cgroup\nnet: {own_servers: true}\n", roots); !strings.Contains(got, "net.own_servers has no effect at tier cgroup") {
		t.Errorf("at tier cgroup:\n%s", got)
	}
}
