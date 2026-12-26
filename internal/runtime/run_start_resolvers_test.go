// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// writtenRunStart makes a runner under the machine config and contract given (a contract of its own YAML after the header
// lines, `net.dns.mode` for instance), lets edit change the config, writes its run_start and returns the line as the
// run wrote it and what it decodes to.
func writtenRunStart(t *testing.T, contract, execPATH string, edit func(*config.Machine)) (string, record.RunStartPayload) {
	t.Helper()
	return writtenRunStartWith(t, contract, execPATH, edit, nil)
}

// writtenRunStartWith is writtenRunStart with editRT changing the compiled table before the line is written.
func writtenRunStartWith(t *testing.T, contract, execPATH string, edit func(*config.Machine), editRT func(*agent.RuleTable)) (string, record.RunStartPayload) {
	t.Helper()
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "config.yaml")
	if err := os.WriteFile(path, []byte("retention: 7d\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, _, err := config.LoadSources(config.Sources{User: path}, home, os.Getuid(), config.TrustAbort)
	if err != nil {
		t.Fatal(err)
	}
	m.LedgerRoot.Value = filepath.Join(home, "runs")
	if edit != nil {
		edit(m)
	}
	c, _, err := agent.LoadBytes(filepath.Join(home, "agent.yaml"), []byte("version: 0\nname: recorded\ncommand: [/bin/true]\n"+contract), nil)
	if err != nil {
		t.Fatal(err)
	}
	rt, ds, err := agent.Compile(c, m, agent.WithHome(home), agent.WithOwnBinaries(""), agent.WithMountInfo(""), agent.WithObserve(), agent.Offline())
	if err != nil {
		t.Fatalf("%v %v", err, ds)
	}
	rt.PATH = execPATH // what compile resolved the contract's names on
	if editRT != nil {
		editRT(rt)
	}
	r := newTestRunner(Deps{Config: m, Enforce: tierBackend{tier: backend.TierObserve}})
	r.rt = rt
	dir := filepath.Join(home, "run")
	w, err := ledger.Open(dir, record.RunRef{ID: "r-00000000-000000000000b-extra1", Agent: "recorded"}, ledger.WithAnchor(nopAnchor{}))
	if err != nil {
		t.Fatal(err)
	}
	r.writer = w
	t.Cleanup(func() { _ = w.Abandon() })
	if err := r.writeRunStart(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, ledger.EventsFile))
	if err != nil {
		t.Fatal(err)
	}
	e, err := record.Decode(bytes.TrimSpace(data))
	if err != nil {
		t.Fatal(err)
	}
	var p record.RunStartPayload
	if err := e.DecodePayload(&p); err != nil {
		t.Fatal(err)
	}
	if err := p.ValidateFields(); err != nil {
		t.Fatalf("the line the run wrote does not validate: %v", err)
	}
	if err := e.ValidateAt(p.RecordMinor); err != nil {
		t.Fatalf("the line the run wrote does not validate at its revision: %v", err)
	}
	return string(data), p
}

// TestRunStartNamesTheMachinesResolvers (record revision 43): run_start lists the resolvers the machine config names,
// canonical, none twice, whether or not the run's DNS mode lets the agent use them, and a machine with none writes no key.
func TestRunStartNamesTheMachinesResolvers(t *testing.T) {
	servers := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53"), netip.MustParseAddrPort("[::ffff:192.0.2.54]:53"),
		netip.MustParseAddrPort("192.0.2.53:53"), netip.MustParseAddrPort("[2001:db8::53]:53")}
	for _, tc := range []struct {
		name     string
		contract string
		servers  []netip.AddrPort
		want     []string
	}{
		{"an explicit list", "", servers, []string{"192.0.2.53:53", "192.0.2.54:53", "[2001:db8::53]:53"}},
		{"under net.dns.mode off, which refuses them", "net:\n  dns:\n    mode: off\n", servers, []string{"192.0.2.53:53", "192.0.2.54:53", "[2001:db8::53]:53"}},
		{"none", "", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, p := writtenRunStart(t, tc.contract, "", func(m *config.Machine) {
				m.Resolver.Value = config.ResolverMode{Auto: false, Servers: tc.servers}
			})
			if p.RecordMinor != record.MinorAskResolverPath || strings.Join(p.Resolvers, " ") != strings.Join(tc.want, " ") {
				t.Fatalf("record_minor %d, resolvers %q, want %q", p.RecordMinor, p.Resolvers, tc.want)
			}
			if has := strings.Contains(data, `"resolvers"`); has != (len(tc.want) > 0) {
				t.Fatalf("key present = %v: %s", has, data)
			}
		})
	}
}

// TestRunStartNamesThePathNamesWereResolvedOn (record revision 43, ADR 0174 D15): run_start lists the PATH directories
// compile resolved the contract's bare names on, in order with an empty element kept, and says whether the contract's
// env.set PATH or the launcher's own gave them; a PATH past a bound is not written and says so.
func TestRunStartNamesThePathNamesWereResolvedOn(t *testing.T) {
	dirs := func(n int) string {
		out := make([]string, n)
		for i := range out {
			out[i] = "/opt/tool" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		}
		return strings.Join(out, ":")
	}
	for _, tc := range []struct {
		name     string
		path     string
		set      bool
		want     []string
		from     string
		omitted  bool
		hasField bool
	}{
		{"inherited", "/usr/local/bin::/usr/bin", false, []string{"/usr/local/bin", "", "/usr/bin"}, record.ExecPathInherited, false, true},
		{"env.set", "/opt/x/bin:/usr/bin", true, []string{"/opt/x/bin", "/usr/bin"}, record.ExecPathEnvSet, false, true},
		{"no path", "", false, nil, "", false, false},
		{"too many directories", dirs(record.MaxExecPath + 1), false, nil, record.ExecPathInherited, true, true},
		{"one directory too long", "/usr/bin:/" + strings.Repeat("a", record.MaxExecPathElement), false, nil, record.ExecPathInherited, true, true},
		{"a control character", "/usr/bin:/opt/\x1bx", false, nil, record.ExecPathInherited, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &agent.RuleTable{PATH: tc.path}
			if tc.set {
				rt.Set = map[string]string{"PATH": tc.path}
			}
			got, from, omitted := execPathOf(rt)
			if strings.Join(got, "\x00") != strings.Join(tc.want, "\x00") || from != tc.from || omitted != tc.omitted {
				t.Fatalf("execPathOf = %q, %q, %v; want %q, %q, %v", got, from, omitted, tc.want, tc.from, tc.omitted)
			}
			p := record.RunStartPayload{RecordMinor: record.MinorAskResolverPath, ExecPath: got, ExecPathFrom: from, ExecPathOmitted: omitted}
			if err := p.ValidateFields(); err != nil {
				t.Fatalf("what the writer makes does not validate: %v", err)
			}
		})
	}
	// Through the writer: the line the launcher writes carries the PATH the compile used, in order, and nothing is computed per exec.
	data, p := writtenRunStart(t, "", "/usr/local/bin::/usr/bin", nil)
	if strings.Join(p.ExecPath, "|") != "/usr/local/bin||/usr/bin" || p.ExecPathFrom != record.ExecPathInherited || !strings.Contains(data, `"exec_path":["/usr/local/bin","","/usr/bin"]`) {
		t.Fatalf("exec_path %q from %q: %s", p.ExecPath, p.ExecPathFrom, data)
	}
	if data, p = writtenRunStart(t, "", "", nil); strings.Contains(data, "exec_path") || len(p.ExecPath) != 0 {
		t.Fatalf("no PATH names a path: %s", data)
	}
}

// TestRunStartNamesTheFilesStoreFolderNamesBoundTo (record revision 43, ADR 0174 D20): run_start lists, sorted by name,
// the file each bare exec.allow name bound to in a /nix/store folder the PATH names directly, so the next run can say
// which now lead elsewhere; a name found elsewhere is not listed, a list past the bound keeps the first names and counts
// the rest, and a run with none writes no key.
func TestRunStartNamesTheFilesStoreFolderNamesBoundTo(t *testing.T) {
	nixStore(t, false, classByFolder) // a machine with a store also lists the names found elsewhere (exec_bound_elsewhere)
	const path = "/nix/store/aaa-jq-1.8/bin:/run/current-system/sw/bin"
	rule := func(name, file string) agent.ExecRule {
		return agent.ExecRule{Raw: name, Path: file, ByName: true, Source: agent.ExecSourceAllow}
	}
	data, p := writtenRunStartWith(t, "", path, nil, func(rt *agent.RuleTable) {
		rt.Exec = append(rt.Exec, rule("jq", "/nix/store/aaa-jq-1.8/bin/jq"), rule("ls", "/run/current-system/sw/bin/ls"))
	})
	want := []record.ExecBound{{Name: "jq", File: "/nix/store/aaa-jq-1.8/bin/jq"}}
	if !reflect.DeepEqual(p.ExecBound, want) || p.ExecBoundOmitted != 0 || !strings.Contains(data, `"exec_bound":[{"name":"jq","file":"/nix/store/aaa-jq-1.8/bin/jq"}]`) {
		t.Fatalf("exec_bound %v omitted %d: %s", p.ExecBound, p.ExecBoundOmitted, data)
	}
	if data, p = writtenRunStartWith(t, "", path, nil, func(rt *agent.RuleTable) {
		rt.Exec = append(rt.Exec, rule("ls", "/run/current-system/sw/bin/ls"))
	}); strings.Contains(data, "exec_bound") || len(p.ExecBound) != 0 {
		t.Fatalf("a run with no store-folder name writes none: %s", data)
	}
	// More names than the record holds: the first ones, sorted, and the count of the rest.
	rt := &agent.RuleTable{PATH: "/nix/store/aaa-p/bin"}
	for i := 0; i < record.MaxExecBound+5; i++ {
		name := "n" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		rt.Exec = append(rt.Exec, rule(name, "/nix/store/aaa-p/bin/"+name))
	}
	rt.Exec = append(rt.Exec, rule("bad\x1b", "/nix/store/aaa-p/bin/bad\x1b"))
	got, omitted := execBoundOf(rt)
	if len(got) != record.MaxExecBound || omitted != 6 || got[0].Name != "naa" {
		t.Fatalf("%d names, omitted %d, first %v", len(got), omitted, got[0])
	}
	pl := record.RunStartPayload{RecordMinor: record.MinorAskResolverPath, ExecBound: got, ExecBoundOmitted: omitted}
	if err := pl.ValidateFields(); err != nil {
		t.Fatalf("what the writer makes does not validate: %v", err)
	}
}
