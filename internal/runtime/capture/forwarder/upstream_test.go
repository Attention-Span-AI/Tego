// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

import (
	"errors"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// TestAManagerWithoutLiveRoutes: an edition that cannot switch a route refuses to forward for a contract that
// declares one, rather than run it with the routes unread, and forwards for every other contract with no route at all.
func TestAManagerWithoutLiveRoutes(t *testing.T) {
	was := newLiveRoutes
	t.Cleanup(func() { newLiveRoutes = was })
	newLiveRoutes = nil
	model := agent.ModelEndpoint{Provider: "anthropic", Host: "api.anthropic.com", Port: 443}
	m, err := NewManager([]agent.ModelEndpoint{model}, Options{Clock: newClock(), Rand: &countingRand{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop() })
	if m.routes != nil || m.listeners[0].chooseRoute() != nil {
		t.Error("a contract without routes has some")
	}
	model.Routes = []agent.ModelRoute{{Name: "corp", Host: "proxy.example", Port: 8443}}
	if _, err := NewManager([]agent.ModelEndpoint{model}, Options{Clock: newClock(), Rand: &countingRand{}}); !errors.Is(err, errNoLiveRoutes) {
		t.Errorf("a contract with routes: %v, want errNoLiveRoutes", err)
	}
}
