// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// Each row of "Checks with limits" names its own check in plain words: 28 rows all titled "Additional protection check"
// told a person nothing. Every flag the record can carry (the capability rows and the network guarantees) has its own
// label, and a flag no table knows is still told apart from the others.
func TestMachineCheckLabelsAreOneToOne(t *testing.T) {
	flags := []string{"net.tcp", "net.udp", "net.unix", "net.dns_broker", "net.ingress_sources", "net.listener_bind",
		"net.listeners_denied", "net.network_bytes", "net.network_connections", "net.network_datagrams",
		"net.network_pending", "net.socket_families", "net.socket_imports_denied", "net.some_future_guarantee", "net.builtin.host_ipc/datagram",
		"some.future_capability"}
	for _, c := range backend.AllCapabilities() {
		flags = append(flags, string(c))
	}
	seen := map[string]string{}
	done := map[string]bool{}
	for _, f := range flags {
		if done[f] {
			continue
		}
		done[f] = true
		label := machineCheckLabel(f)
		if label == "" || label == "Additional protection check" {
			t.Errorf("%s: label %q says nothing", f, label)
		}
		if strings.ContainsAny(label, "._") {
			t.Errorf("%s: label %q shows the flag's own spelling", f, label)
		}
		if other, dup := seen[label]; dup {
			t.Errorf("%s and %s share the label %q", f, other, label)
		}
		seen[label] = f
	}
}
