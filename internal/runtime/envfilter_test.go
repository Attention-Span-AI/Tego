// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// fakeToken is a GitHub token's shape built here, so no secret-looking literal sits in the source.
var fakeToken = "ghp_" + strings.Repeat("a", 36)

// launcherEnviron is a launcher's environment with credentials by name and by value, a proxy with a password, a name a
// record cannot hold, and the ordinary variables that look alike.
func launcherEnviron() []string {
	return []string{
		"PATH=/usr/bin", "HOME=/home/u", "KEYBOARD_LAYOUT=us", "TOKENIZERS_PARALLELISM=false",
		"GITHUB_TOKEN=gh-value", "GH_TOKEN=inherited", "NPM_TOKEN=npm-value", "ANTHROPIC_API_KEY=model-key",
		"UPLOAD=" + fakeToken, "HTTPS_PROXY=http://u:pw@proxy:3128", "a-b_TOKEN=odd",
	}
}

// TestFilterEnvLeavesOutCredentials (ADR 0067 D5): with no env.pass, a variable whose name or value looks like a
// credential is left out unless env.keep names it; one env.deny removes or env.set replaces is not counted as dropped;
// a proxy's value is not checked. Under a pass list, and for a contract Tego generated, nothing is dropped as a credential.
func TestFilterEnvLeavesOutCredentials(t *testing.T) {
	inherit := &agent.RuleTable{EnvKeep: []string{"ANTHROPIC_API_KEY"}, Deny: []string{"NPM_TOKEN"}, Set: map[string]string{"GH_TOKEN": "contract"}}
	b := filterEnv(inherit, launcherEnviron())
	want := []string{"PATH=/usr/bin", "HOME=/home/u", "KEYBOARD_LAYOUT=us", "TOKENIZERS_PARALLELISM=false",
		"ANTHROPIC_API_KEY=model-key", "HTTPS_PROXY=http://u:pw@proxy:3128", "GH_TOKEN=contract"}
	if !slices.Equal(b.env, want) {
		t.Errorf("env\n got %q\nwant %q", b.env, want)
	}
	if want := []string{"GITHUB_TOKEN", "UPLOAD", "a-b_TOKEN"}; !slices.Equal(b.dropped, want) {
		t.Errorf("dropped %q, want %q", b.dropped, want)
	}

	pass := &agent.RuleTable{Env: []string{"PATH", "GITHUB_TOKEN"}, EnvKeep: []string{"ANTHROPIC_API_KEY"}}
	b = filterEnv(pass, launcherEnviron())
	if want := []string{"PATH=/usr/bin", "GITHUB_TOKEN=gh-value", "ANTHROPIC_API_KEY=model-key"}; !slices.Equal(b.env, want) || len(b.dropped) != 0 {
		t.Errorf("pass list: env %q dropped %q, want %q and none", b.env, b.dropped, want)
	}

	b = filterEnv(&agent.RuleTable{EnvWhole: true}, launcherEnviron())
	if !slices.Equal(b.env, launcherEnviron()) || len(b.dropped) != 0 {
		t.Errorf("generated contract: env %q dropped %q, want everything and none", b.env, b.dropped)
	}
}

// TestRecordedEnvDroppedCapsAndCounts: the record holds at most record.MaxEnvDropped names and never one outside its
// name pattern; the rest are counted.
func TestRecordedEnvDroppedCapsAndCounts(t *testing.T) {
	var dropped []string
	for i := range record.MaxEnvDropped + 5 {
		dropped = append(dropped, "A"+strconv.Itoa(1000+i)+"_TOKEN")
	}
	dropped = append(dropped, "b-c_TOKEN")
	names, more := recordedEnvDropped(dropped)
	if len(names) != record.MaxEnvDropped || more != 6 || slices.Contains(names, "b-c_TOKEN") {
		t.Errorf("%d names, %d more, want %d and 6 without the odd name", len(names), more, record.MaxEnvDropped)
	}
}

// TestRunStartRecordsTheEnvFilter: the run_start line a launch writes says how the run chose the agent's variables and
// names, never values, those it left out; a pass-list run writes the filter and no names; the line validates.
func TestRunStartRecordsTheEnvFilter(t *testing.T) {
	for name, tc := range map[string]struct {
		env         string
		wantFilter  string
		wantDropped []string
		wantMore    int
	}{
		"no env.pass": {"", record.EnvFilterCredentials, []string{"ANTHROPIC_API_KEY", "GH_TOKEN", "GITHUB_TOKEN", "NPM_TOKEN", "UPLOAD"}, 1},
		"keep":        {"env:\n  keep: [GITHUB_TOKEN]\n", record.EnvFilterCredentials, []string{"ANTHROPIC_API_KEY", "GH_TOKEN", "NPM_TOKEN", "UPLOAD"}, 1},
		"pass list":   {"env:\n  pass: [PATH, GITHUB_TOKEN]\n", record.EnvFilterPass, nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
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
			c, _, err := agent.LoadBytes(filepath.Join(home, "agent.yaml"), []byte("version: 0\nname: recorded\ncommand: [/bin/true]\n"+tc.env), nil)
			if err != nil {
				t.Fatal(err)
			}
			rt, ds, err := agent.Compile(c, m, agent.WithHome(home), agent.WithOwnBinaries(""), agent.WithMountInfo(""), agent.WithObserve(), agent.Offline())
			if err != nil {
				t.Fatalf("%v %v", err, ds)
			}
			r := newTestRunner(Deps{Config: m, Enforce: tierBackend{tier: backend.TierObserve}, Environ: launcherEnviron()})
			r.rt = rt
			dir := filepath.Join(home, "run")
			w, err := ledger.Open(dir, record.RunRef{ID: "r-00000000-000000000000b-extra0", Agent: "recorded"}, ledger.WithAnchor(nopAnchor{}))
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
			if p.EnvFilter != tc.wantFilter || !slices.Equal(p.EnvDropped, tc.wantDropped) || p.EnvDroppedMore != tc.wantMore {
				t.Errorf("env_filter %q env_dropped %q more %d, want %q %q %d", p.EnvFilter, p.EnvDropped, p.EnvDroppedMore,
					tc.wantFilter, tc.wantDropped, tc.wantMore)
			}
			for _, value := range []string{"gh-value", "npm-value", fakeToken, "odd"} {
				if bytes.Contains(data, []byte(value)) {
					t.Errorf("run_start holds the value %q: %s", value, data)
				}
			}
			if err := e.ValidateAt(record.Minor); err != nil {
				t.Errorf("the line the run wrote does not validate: %v", err)
			}
		})
	}
}
