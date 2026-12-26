// SPDX-License-Identifier: AGPL-3.0-only

// Package dns answers the two network questions the supervisor asks about a destination it read out of a
// target process: "is this one of the machine's DNS resolvers?" and "does a compiled net.allow entry admit
// this ip:port right now?".
//
// ReadResolvConf/SystemResolvers take the /etc/resolv.conf snapshot a run starts with (SEMANTICS §5: the
// resolver is allowed on UDP and TCP 53 in every tier); an unreadable or empty file yields no addresses and
// the exception then matches nothing.
//
// Set holds the compiled agent.NetRule entries with their live IP sets and matches a netip.AddrPort against
// them (host:port exact, cidr:port, port 0 for ICMP/raw — R7). Host entries are re-resolved on TTL by Refresh
// or by the background Run loop: the merge happens before the swap and a lookup failure keeps the stale
// addresses, so a transient DNS outage never turns into a refusal (R8a, R27, E29). A successful lookup makes
// its answer the entry's latest, and the addresses it no longer answers stay admitted for KeepEarlier after
// the lookup that last answered them, at most MaxEarlier an entry, so a program of the run that resolved the
// name a little earlier is not refused an allowed host (ADR 0176). Readers are lock-free: a Match reads one
// atomically-stored immutable snapshot. Refreshed hands the addresses the set admits now back as rule-table
// entries, so a second enforcer of the same entries (tier 2's kernel rows) can follow the set.
//
// Again looks names up out of turn, those of one port when a destination missed every entry and all of them when a program
// is about to ask the resolver itself, and tells whoever waits when the answers are in the sets and in what follows them.
// It holds the bounds on how often (ADR 0176, note of 2026-12-25).
//
// Imports: standard library (net, net/netip), pkg/spec/agent
// Must not import: internal/runtime/*, internal/ledger, internal/check, cilium/ebpf
package dns
