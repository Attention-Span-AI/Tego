// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ADR 0174: the run_start line a run writes names the built-in rows outside the home that matched on this machine, and
// a run with none writes no key.
func TestRunStartNamesTheBuiltInRowsThatMatched(t *testing.T) {
	for name, rows := range map[string][]string{"two matched": {"/run/secrets", "/run/keys"}, "none matched": nil} {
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
			c, _, err := agent.LoadBytes(filepath.Join(home, "agent.yaml"), []byte("version: 0\nname: recorded\ncommand: [/bin/true]\n"), nil)
			if err != nil {
				t.Fatal(err)
			}
			rt, ds, err := agent.Compile(c, m, agent.WithHome(home), agent.WithOwnBinaries(""), agent.WithMountInfo(""), agent.WithObserve(), agent.Offline())
			if err != nil {
				t.Fatalf("%v %v", err, ds)
			}
			rt.BuiltInRows = rows // what a machine with those places would have compiled
			r := newTestRunner(Deps{Config: m, Enforce: tierBackend{tier: backend.TierObserve}})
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
			if !slices.Equal(p.BuiltInRows, rows) {
				t.Fatalf("run_start builtin_rows = %q, want %q", p.BuiltInRows, rows)
			}
			if has := strings.Contains(string(data), `"builtin_rows"`); has != (len(rows) > 0) {
				t.Fatalf("key present = %v for %d rows: %s", has, len(rows), data)
			}
			if err := p.ValidateFields(); err != nil {
				t.Fatalf("the line the run wrote does not validate: %v", err)
			}
		})
	}
}
