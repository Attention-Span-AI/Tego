// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestRoutesAreRefusedWhereNothingCanSwitchThem: in an edition without live model routes a contract that
// declares one does not compile, with one error that says what to write instead; the same contract without the routes
// compiles there.
func TestRoutesAreRefusedWhereNothingCanSwitchThem(t *testing.T) {
	was := LiveModelRoutes
	t.Cleanup(func() { LiveModelRoutes = was })
	LiveModelRoutes = false
	f := newFixture(t)
	const head = "version: 0\nname: routed\ncommand: [\"python\", \"agent.py\"]\ncapture: forwarder\nmodels:\n" +
		"  - {provider: anthropic, host: api.anthropic.com, port: 443"
	path := filepath.Join(f.project, "routed.yaml")
	f.file(path, head+", routes: [{name: corp, host: proxy.example, port: 443}]}\n", 0o644)
	_, ds, err := Load(path, f.profiles())
	var said []Diagnostic
	for _, d := range ds {
		if d.IsError() {
			said = append(said, d)
		}
	}
	if err == nil || len(said) != 1 || !strings.Contains(said[0].Message, "not in this edition of Tego") ||
		!strings.Contains(said[0].Fix, "remove routes:") || !strings.Contains(said[0].Fix, backend.ForTeams) {
		t.Errorf("a contract with routes: %v\n%s", err, render(ds))
	}
	f.load(head + "}\n")
}
