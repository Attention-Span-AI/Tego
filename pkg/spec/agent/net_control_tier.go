// SPDX-License-Identifier: AGPL-3.0-only

package agent

import "github.com/attention-span-ai/tego/pkg/spec/backend"

// ownServers carries net.own_servers (ADR 0206) and says at which of the run's tiers it does nothing: at a root tier the
// run's network programs decide the listeners and connects, and they do not know which listeners are the run's own.
func (k *compiler) ownServers() {
	if k.c.Net == nil || !k.c.Net.OwnServers {
		return
	}
	k.rt.OwnServers = true
	for _, t := range k.rt.Reach {
		if t == backend.TierCgroup || t == backend.TierBPFLSM {
			k.ds.warnf(k.pos("net.own_servers"), CodeUnenforced, "net.own_servers: true has no effect at tier %s: "+
				"a server of the agent on a port no net.listen entry names stays refused there", t).
				fix("use tier: landlock, or name each port the agent listens on under net.listen").ofLevel().only(t)
		}
	}
}

// Packet admission and socket resource budgets require a kernel network plane.
// A listener bind alone can retain the explicitly weaker supervisor guarantee.
func (k *compiler) networkControlTier() {
	l := k.rt.NetLimits
	if k.rt.Ingress == nil && l.Bytes == nil && l.DatagramsPerSecond == nil && l.Connections == nil && l.PendingConnects == nil {
		return
	}
	if k.rt.Tier == backend.TierLandlock || k.rt.Tier == backend.TierObserve {
		k.ds.errorf(k.pos("net"), CodeUnenforced, "net.ingress and net.limits require tier cgroup or bpflsm with their kernel network attachments")
	}
}
