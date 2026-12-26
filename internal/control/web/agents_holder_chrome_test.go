// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/attention-span-ai/tego/internal/control/agents"
)

// agentsHolder serves a view a test can replace while the page is open.
type agentsHolder struct{ v atomic.Pointer[agents.View] }

func (h *agentsHolder) Load(context.Context, time.Time) agents.View { return *h.v.Load() }

func holdAgents(v agents.View) *agentsHolder {
	h := &agentsHolder{}
	h.v.Store(&v)
	return h
}
