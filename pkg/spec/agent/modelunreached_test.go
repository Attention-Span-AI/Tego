// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestModelUnreachedWarning: a written net: section that covers no models: endpoint is warned of where the agent
// connects to the model itself, and nowhere the forwarder carries the call or an entry may cover the host.
func TestModelUnreachedWarning(t *testing.T) {
	t.Parallel()
	const (
		ll, cg, lsm = backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM
		anthropic   = "models:\n  - {provider: anthropic, host: api.example.com, port: 443}\n"
		local       = "models:\n  - {provider: local, host: llm.example.com, port: 8443}\n"
		other       = "net:\n  allow: [\"other.example.com:443\"]\n"
		off, uprobe = "capture: off\n", "capture: uprobe\n"
	)
	all := []backend.Tier{ll, cg, lsm}
	root := []backend.Tier{cg, lsm}
	for _, tc := range []struct {
		name, top, base string // the contract's own keys, and the profile it extends
		observe         bool
		at              []backend.Tier // the tiers the warning holds at
		says            []string
		file            string // the file of the warning, the one that wrote net:
	}{
		{name: "a profile's section, capture off", top: off + anthropic, base: other, at: all,
			says: []string{"api.example.com:443", `"- api.example.com:443"`, "top.yaml"}, file: "profiles/base.yaml"},
		{name: "the contract's own section", top: off + anthropic + other, at: all, says: []string{"api.example.com:443"}, file: "top.yaml"},
		{name: "a pinned uprobe", top: uprobe + anthropic, base: other, at: root, says: []string{"capture: uprobe"}, file: "profiles/base.yaml"},
		{name: "a pinned uprobe at landlock", top: "tier: landlock\n" + uprobe + anthropic, base: other},
		{name: "auto, a provider the forwarder routes", top: anthropic, base: other},
		{name: "auto, a provider with no base URL variable", top: local, base: other, at: root,
			says: []string{"llm.example.com:8443"}, file: "profiles/base.yaml"},
		{name: "the forwarder", top: "capture: forwarder\n" + anthropic, base: other},
		{name: "two endpoints, one named", top: off + anthropic + "  - {provider: local, host: llm.example.com, port: 8443}\n" +
			"net:\n  allow: [\"api.example.com:443\"]\n", at: all, says: []string{`"- llm.example.com:8443"`}, file: "top.yaml"},
		{name: "named in another spelling", top: off + anthropic, base: "net:\n  allow: [\"API.Example.com.:443\"]\n"},
		{name: "held by net.ask", top: off + anthropic, base: "net:\n  ask: [\"api.example.com:443\"]\n"},
		{name: "a range on the port", top: off + anthropic, base: "net:\n  allow: [\"10.0.0.0/8:443\"]\n"},
		{name: "an address on the port", top: off + anthropic, base: "net:\n  allow: [\"10.1.2.3:443\"]\n"},
		{name: "an entry with no port of its own", top: off + anthropic, base: "net:\n  allow: [\"api.example.com:0\"]\n"},
		{name: "a range on another port", top: off + anthropic, base: "net:\n  allow: [\"10.0.0.0/8:80\"]\n", at: all, file: "profiles/base.yaml"},
		{name: "the host on another port", top: off + anthropic, base: "net:\n  allow: [\"api.example.com:80\"]\n", at: all, file: "profiles/base.yaml"},
		{name: "no file writes net", top: off + anthropic},
		{name: "open", top: off + anthropic + "net: {mode: open}\n"},
		{name: "a record-only run", top: off + anthropic, base: other, observe: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			for i, h := range []string{"api.example.com", "other.example.com", "llm.example.com"} {
				f.resolver.table[h] = []netip.Addr{netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)})}
			}
			head, profiles := "version: 0\nname: m\ncommand: [\"/bin/sh\"]\n", mapSource{}
			if tc.base != "" {
				head, profiles["base"] = head+"extends: base\n", tc.base
			}
			c, ds, err := LoadBytes("top.yaml", []byte(head+tc.top), profiles)
			if err != nil {
				t.Fatalf("load: %v\n%s", err, render(ds))
			}
			opts := []CompileOption{WithTiers(all...)}
			if tc.observe {
				opts = append(opts, WithObserve())
			}
			rt, ds := f.compile(c, opts...)
			for _, tier := range all {
				if !slices.Contains(rt.Reach, tier) {
					continue
				}
				var got []Diagnostic
				for _, d := range ForTier(ds, tier) {
					if d.Code == CodeModelUnreached {
						got = append(got, d)
					}
				}
				if want := slices.Contains(tc.at, tier); (len(got) == 1) != want || len(got) > 1 {
					t.Fatalf("at tier %s: %d warnings, want one: %v\n%s", tier, len(got), want, render(ds))
				}
				for _, d := range got {
					if d.File != tc.file {
						t.Errorf("at tier %s: the warning is of %s, want %s", tier, d.File, tc.file)
					}
					for _, s := range tc.says {
						if !strings.Contains(d.Message, s) {
							t.Errorf("at tier %s: %q does not say %q", tier, d.Message, s)
						}
					}
				}
			}
		})
	}
}
