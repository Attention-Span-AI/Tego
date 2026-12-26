// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

const netDefaultHead = "version: 0\nname: t\ncommand: [\"python\"]\n"

// loadCanonical loads src, then the canonical bytes it writes, and returns both contracts with those bytes (R13).
func loadCanonical(t *testing.T, src string) (c, again *Contract, canonical []byte) {
	t.Helper()
	c, ds, err := LoadBytes("a.yaml", []byte(src), nil)
	if err != nil {
		t.Fatalf("load: %v\n%s", err, render(ds))
	}
	canonical, err = c.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	again, ds, err = LoadBytes("contract.yaml", canonical, nil)
	if err != nil {
		t.Fatalf("load of its canonical bytes: %v\n%s\n%s", err, render(ds), canonical)
	}
	if b, err := again.Canonical(); err != nil || !bytes.Equal(b, canonical) {
		t.Fatalf("the canonical bytes do not load back to themselves (%v):\n%s\n--- again:\n%s", err, canonical, b)
	}
	return c, again, canonical
}

// TestNetDefaultSection: a contract none of whose files writes net: gets the section net: {} (ADR 0179), so every
// component past Load decides its connects as under a section the author wrote: NetUnrestricted is false. Canonical
// writes the section itself, so a run's contract.yaml compiles to the same table.
func TestNetDefaultSection(t *testing.T) {
	c, again, canonical := loadCanonical(t, netDefaultHead)
	if c.Net == nil || len(c.Net.Allow) != 0 || !c.NetDefaulted() {
		t.Fatalf("Net = %+v, NetDefaulted %v; want the empty default section", c.Net, c.NetDefaulted())
	}
	if rt := (&RuleTable{Contract: c}); rt.NetUnrestricted() || rt.HostSocketsRefused() {
		t.Fatalf("a contract with no net: section is unrestricted (NetUnrestricted %v, HostSocketsRefused %v)", rt.NetUnrestricted(), rt.HostSocketsRefused())
	}
	if !bytes.Contains(canonical, []byte("\nnet: {}\n")) {
		t.Fatalf("Canonical does not write the default section:\n%s", canonical)
	}
	if again.Net == nil || again.NetDefaulted() {
		t.Fatalf("the canonical copy reads Net %+v, NetDefaulted %v; want the section as written", again.Net, again.NetDefaulted())
	}
}

// TestNetDefaultModelEntries: the default section names each models: endpoint the agent may connect to itself, so a
// contract with models, routes or a budget still reaches its model host (ADR 0179 decision 2): every capture but a
// pinned forwarder, which reaches the host on the run's behalf. The entries never raise model-direct-bypass.
func TestNetDefaultModelEntries(t *testing.T) {
	models := "models:\n  - {provider: anthropic, host: api.example.com, port: 443}\n  - {provider: openai, host: 127.0.0.1, port: 8080}\n" +
		"  - {provider: other, host: api.example.com, port: 443}\n  - {provider: local, host: \"[::1]\", port: 9443}\n"
	both := []string{"api.example.com:443", "127.0.0.1:8080", "[::1]:9443"}
	for _, tc := range []struct {
		capture string
		want    []string
	}{
		{"", both},
		{"capture: auto\n", both},
		{"capture: uprobe\n", both},
		{"capture: off\n", both},
		{"capture: forwarder\n", nil},
	} {
		c, ds, err := LoadBytes("a.yaml", []byte(netDefaultHead+models+tc.capture), nil)
		if err != nil {
			t.Fatalf("%q: %v\n%s", tc.capture, err, render(ds))
		}
		if c.Net == nil || !slices.Equal(c.Net.Allow, tc.want) {
			t.Errorf("%q: net.allow = %v, want %v", tc.capture, c.Net, tc.want)
		}
		for _, d := range ds {
			if d.Code == CodeModelDirectBypass {
				t.Errorf("%q: the default's own entry warned: %v", tc.capture, d)
			}
		}
	}
	// An author's own entry for a model host still warns (E27), as before.
	_, ds, err := LoadBytes("a.yaml", []byte(netDefaultHead+models+"net:\n  allow: [\"api.example.com:443\"]\n"), nil)
	if err != nil || !slices.ContainsFunc(ds, func(d Diagnostic) bool { return d.Code == CodeModelDirectBypass }) {
		t.Errorf("a written net.allow entry naming a model host no longer warns (%v):\n%s", err, render(ds))
	}
}

// TestNetDefaultModelHostUnresolved: a models: host that does not resolve does not fail the compile of a contract
// with no net: section, since no line of the contract asked for the lookup: compile warns, and the table keeps the
// entry with no address and no lookup time, which the run's refresher looks up again until it answers
// (internal/platform/dns TestRefreshAdmitsAHostCompileCouldNotResolve). The same host in a net.allow the author
// wrote stays an error.
func TestNetDefaultModelHostUnresolved(t *testing.T) {
	const models = "capture: off\nmodels:\n  - {provider: anthropic, host: nope.invalid, port: 443}\n"
	f := newFixture(t)
	rt, ds := f.compile(f.load(netDefaultHead + models))
	const want = "models: host nope.invalid not resolved"
	warned := slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return d.Code == CodeHostUnresolvable && d.Severity == SeverityWarning && strings.Contains(d.Message, want) &&
			strings.Contains(d.Message, "a run admits it once a later lookup of the name answers")
	})
	if !warned || HasErrors(ds) {
		t.Fatalf("want one warning %q and no error:\n%s", want, render(ds))
	}
	if len(rt.Net) != 1 || rt.Net[0].Host != "nope.invalid" || rt.Net[0].Port != 443 || len(rt.Net[0].IPs) != 0 ||
		!rt.Net[0].ResolvedAt.IsZero() || rt.Net[0].Static {
		t.Fatalf("the table's entry for the unresolved model host: %+v, want the host with no address and no lookup time", rt.Net)
	}
	c := f.load(netDefaultHead + models + "net:\n  allow: [\"nope.invalid:443\"]\n")
	if _, ds, err := Compile(c, f.machine, f.opts()...); err == nil || !hasCode(ds, CodeHostUnresolvable) {
		t.Fatalf("an unresolvable host the author wrote compiled (%v):\n%s", err, render(ds))
	}
}

// TestNetDefaultOpenForm: net: {mode: open} is the old reading of a contract with no net: section, every destination
// allowed: Net is nil after Load, and Canonical writes the form back, since contract.yaml without it would load as the
// default section (R13).
func TestNetDefaultOpenForm(t *testing.T) {
	c, again, canonical := loadCanonical(t, netDefaultHead+"net: {mode: open}\nhost_sockets: true\n")
	for _, x := range []*Contract{c, again} {
		rt := &RuleTable{Contract: x}
		if x.Net != nil || x.NetDefaulted() || !rt.NetUnrestricted() || !rt.HostSocketsOpened() {
			t.Fatalf("Net = %+v, NetDefaulted %v, NetUnrestricted %v; want the unrestricted state", x.Net, x.NetDefaulted(), rt.NetUnrestricted())
		}
	}
	if !bytes.Contains(canonical, []byte("\nnet:\n  mode: open\n")) {
		t.Fatalf("Canonical does not write net: {mode: open}:\n%s", canonical)
	}
	if _, ok := c.Pos("net.mode"); ok {
		t.Error("an origin under net. survives the open form, whose section is gone")
	}
}

// TestNetDefaultRecordedBytes: a run's recorded contract with no net: key was written before ADR 0179, when that
// meant every destination allowed. LoadRecordedBytes reads it so, and Canonical gives its bytes back unchanged, so
// the run's contract_hash reproduces; bytes Canonical writes now always hold a net: key and read the same either way.
func TestNetDefaultRecordedBytes(t *testing.T) {
	old := []byte("version: 0\nname: t\ncommand:\n  - python\n")
	c, ds, err := LoadRecordedBytes("contract.yaml", old, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, render(ds))
	}
	if rt := (&RuleTable{Contract: c}); c.Net != nil || !rt.NetUnrestricted() {
		t.Fatalf("a pre-0179 record loaded as Net %+v, NetUnrestricted %v; want the unrestricted state", c.Net, rt.NetUnrestricted())
	}
	if b, err := c.Canonical(); err != nil || !bytes.Equal(b, old) {
		t.Fatalf("Canonical of a pre-0179 record = %q (%v), want its own bytes %q", b, err, old)
	}
	for _, src := range []string{netDefaultHead, netDefaultHead + "net: {mode: open}\n"} {
		authored, _, canonical := loadCanonical(t, src)
		recorded, ds, err := LoadRecordedBytes("contract.yaml", canonical, nil)
		if err != nil {
			t.Fatalf("%v\n%s", err, render(ds))
		}
		if b, err := recorded.Canonical(); err != nil || !bytes.Equal(b, canonical) || (authored.Net == nil) != (recorded.Net == nil) {
			t.Errorf("%q: recorded load of its canonical bytes gives %q (%v), Net %+v; want the bytes back and Net %+v", src, b, err, recorded.Net, authored.Net)
		}
	}
}

// TestNetDefaultRefusals: mode takes one value; mode: open beside another net: key, or over a profile whose net:
// section restricts, is a contradiction (else net: {mode: open} would loosen tego/no-prod); a profile cannot set it.
func TestNetDefaultRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		profiles  mapSource
		want      string
	}{
		{"unknown mode", "net: {mode: closed}\n", nil, "net mode"},
		{"mode beside allow", "net: {mode: open, allow: [\"example.com:443\"]}\n", nil, "takes no other net: key"},
		{"mode beside an empty allow", "net: {mode: open, allow: []}\n", nil, "takes no other net: key"},
		{"over a profile's section", "extends: p\nnet: {mode: open}\n", mapSource{"p": "version: 0\nnet: {}\n"}, "cannot open what the net: section of profile"},
		{"in a profile", "extends: p\n", mapSource{"p": "version: 0\nnet: {mode: open}\n"}, "net.mode is the top-level contract's own"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var src ProfileSource
			if tc.profiles != nil {
				src = tc.profiles
			}
			c, ds, err := LoadBytes("a.yaml", []byte(netDefaultHead+tc.src), src)
			if err == nil || c != nil {
				t.Fatalf("loaded: %+v\n%s", c, render(ds))
			}
			if !strings.Contains(render(ds), tc.want) {
				t.Fatalf("diagnostics lack %q:\n%s", tc.want, render(ds))
			}
		})
	}
	// A profile with no net: section leaves the open form to the contract.
	c, ds, err := LoadBytes("a.yaml", []byte(netDefaultHead+"extends: p\nnet: {mode: open}\n"), mapSource{"p": "version: 0\nexec: {allow: [python]}\n"})
	if err != nil || c.Net != nil {
		t.Fatalf("open over a profile with no net: section: %v, Net %+v\n%s", err, c, render(ds))
	}
	// A profile's own section is what a contract with no net: section gets, not the default.
	c, ds, err = LoadBytes("a.yaml", []byte(netDefaultHead+"extends: p\n"), mapSource{"p": "version: 0\nnet: {allow: [\"10.0.0.1:443\"]}\n"})
	if err != nil || c.NetDefaulted() || c.Net == nil || !slices.Equal(c.Net.Allow, []string{"10.0.0.1:443"}) {
		t.Fatalf("a profile's section: %v, Net %+v, NetDefaulted %v\n%s", err, c.Net, c.NetDefaulted(), render(ds))
	}
}

// TestNetDefaultWarns: compile says in one line, at the contract, why a run of a contract with no net: section has its
// connects refused and how to open them; a written section and the open form say nothing of it. Nor is a record-only
// compile told (`tego run --observe`, which refuses nothing): the line stood beside "this run enforces nothing".
func TestNetDefaultWarns(t *testing.T) {
	t.Parallel()
	const want = "no net: section, so every connection is refused but name lookups and Tego's own endpoints: " +
		"name each host the agent needs under net.allow, or write net: {mode: open} to allow every destination"
	for _, tc := range []struct {
		src     string
		observe bool
		warn    bool
	}{
		{"", false, true},
		{"net: {}\n", false, false},
		{"net: {mode: open}\n", false, false},
		{"", true, false},
		{"host_sockets: true\n", true, false},
	} {
		f := newFixture(t)
		var opts []CompileOption
		if tc.observe {
			opts = append(opts, WithObserve())
		}
		_, ds := f.compile(f.load(netDefaultHead+tc.src), opts...)
		var got []Diagnostic
		for _, d := range ds {
			if d.Code == CodeNetDefault {
				got = append(got, d)
			}
		}
		if tc.warn != (len(got) == 1) || len(got) > 1 {
			t.Fatalf("%q (observe %v): net-default diagnostics %v, want one: %v", tc.src, tc.observe, got, tc.warn)
		}
		if tc.warn && (got[0].Message != want || got[0].Severity != SeverityWarning || got[0].Informational() || got[0].Line != 0) {
			t.Fatalf("%q: %+v, want a file-level warning %q", tc.src, got[0], want)
		}
	}
}
