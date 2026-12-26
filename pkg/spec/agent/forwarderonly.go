// SPDX-License-Identifier: AGPL-3.0-only

package agent

import "github.com/attention-span-ai/tego/pkg/spec/identity"

// noCapture says why a run of this contract captures nothing, who refuses a budget for it, and the first half of the
// fix; ok is false where it captures.
func (k *compiler) noCapture() (why, refused, fix string, ok bool) {
	switch {
	case k.rt.Capture != CaptureOff:
		return "", "", "", false
	case k.c.Capture == CaptureOff || !k.m.Capture.Bounded:
		return "the contract sets capture: off, so no model traffic is metered", "every run of this contract is refused",
			"write capture: forwarder and the model's endpoint under models:", true
	}
	return "the machine's capture ceiling is off (" + k.m.Capture.Source.String() + "), so no model traffic is metered",
		"every run of this contract on this machine is refused", "raise the machine config's capture: ceiling", true
}

// forwarderOnly reports, where the run captures nothing, each key that only Tego's forwarder acts on, at its own line:
// with a direct connection to the model no request passes through Tego, so the key does nothing. The tokens, cost_usd
// and repeats limits are [budget-unmetered], for their run is refused at launch (budgetsUnmetered's comment). net.http,
// net.proxy, credentials:, models[].routes, models[].tls: false and ask.hold: request are errors where the contract
// does not say capture: forwarder, or the machine gives none. TestForwarderOnlyKeysAreListed holds every key of the
// contract to one of these.
func (k *compiler) forwarderOnly() {
	why, refused, fix, ok := k.noCapture()
	if !ok {
		return
	}
	declared, _ := k.modelBudgets()
	for _, name := range declared {
		k.ds.warnf(k.pos("limits."+name), identity.CodeBudgetUnmetered, "limits.%s budget never trips: %s, and %s", name, why, refused).
			fix("%s, or bound the run with limits.wall in its place", fix)
	}
	if k.rt.Limits.Window > 0 {
		k.ds.warnf(k.pos("limits.window"), CodeForwarderOnly, "limits.window has nothing to add up: %s", why).
			fix("%s, or remove it", fix)
	}
	// With no net: section the endpoints are the run's net.allow (ADR 0179): there they act.
	if len(k.c.Models) > 0 && !k.c.NetDefaulted() {
		k.ds.warnf(k.pos("models"), CodeForwarderOnly, "models: does nothing: %s, and net: alone says which hosts the run may reach", why).
			fix("%s, or remove models: and name the host in net.allow", fix)
	}
}
