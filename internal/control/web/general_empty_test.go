// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/contractsrc"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// A person with no general contract and no machine baseline entry sees only their own contracts: the two cards for what
// they cannot use ("General launch is not built yet", digests, a locked baseline with no entries) are not shown.
func TestContractsPageHidesTheMachineCardsWhenNothingIsConfigured(t *testing.T) {
	t.Parallel()
	s := newServer(t, fixture(t))
	s.cfg.Machine = config.Builtin()
	s.cfg.Machine.Home = t.TempDir()
	s.readGeneral = func(ctx context.Context, m *config.Machine, uid int) contractsrc.General {
		return contractsrc.ReadGeneralWithSource(ctx, m, uid, func(string, bool, int, int64) (config.PolicySource, bool, error) {
			return config.PolicySource{}, true, nil
		})
	}
	w := do(s, "GET", "/rules", "127.0.0.1:8484", login(t, s))
	if w.Code != http.StatusOK {
		t.Fatalf("%d", w.Code)
	}
	text := pageText(t, w.Body.String())
	for _, bad := range []string{"General contract", "General launch is not built yet", "Source and profile digests", "Machine baseline", "No machine baseline entries"} {
		if strings.Contains(text, bad) {
			t.Errorf("a person with nothing configured sees %q", bad)
		}
	}
	if !strings.Contains(text, "Which rules hold each agent?") {
		t.Errorf("the page lost its own contracts: %s", text)
	}
}
