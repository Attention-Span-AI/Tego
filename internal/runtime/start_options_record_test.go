// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// run_start holds the start options the launcher gave the run, and no member when it gave none to record.
func TestRunStartRecordsTheStartOptions(t *testing.T) {
	for _, c := range []struct {
		name string
		opts *[]string
		want string
	}{
		{"a watch or an adoption", nil, ""},
		{"no option given", &[]string{}, `"start_options":[]`},
		{"options given", &[]string{"--tier=landlock", "--offline"}, `"start_options":["--tier=landlock","--offline"]`},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newTestRunner(Deps{Enforce: tierBackend{tier: backend.TierObserve}, StartOptions: c.opts})
			r.rt = &agent.RuleTable{Contract: &agent.Contract{Name: "recorded"}, Record: agent.RecordSummary}
			dir := filepath.Join(t.TempDir(), "run")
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
			line := bytes.TrimSpace(data)
			if c.want == "" {
				if strings.Contains(string(line), "start_options") {
					t.Fatalf("run_start says options: %s", line)
				}
			} else if !strings.Contains(string(line), c.want) {
				t.Fatalf("run_start lacks %s: %s", c.want, line)
			}
		})
	}
}
