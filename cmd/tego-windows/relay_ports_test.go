// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package main

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// TestDashboardPortsAreTheAgentPackages holds relay.go's numbers to the agent package's. That package is the Linux
// side's and builds for Linux alone, so the test does too.
func TestDashboardPortsAreTheAgentPackages(t *testing.T) {
	if dashboardPort != agent.DashboardPort || dashboardPortLast != agent.DashboardPortLast {
		t.Fatalf("%d to %d, the dashboard's ports are %d to %d", dashboardPort, dashboardPortLast, agent.DashboardPort, agent.DashboardPortLast)
	}
}
