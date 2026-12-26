// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// signInResolver looks the sign-in hosts up; a variable so a test asks no resolver.
var signInResolver agent.Resolver = net.DefaultResolver

// signInLookup bounds the wait at a run's end.
const signInLookup = 2 * time.Second

// signInHint is what a person at a terminal is told when the run refused the agent's own sign-in: the sign-in goes before
// the run, by this command. "" when it refused none. The refusal stays as it is.
//
// A sign-in shows itself in one of two ways. It listens on a port of its own for the browser's answer, which the record
// names, or it asks its own page for a code. The record names a refused destination by its address alone where no rule names the host, so the agent's sign-in hosts
// are looked up here: only for an agent whose hosts are known, and only after the run refused a connection to the port
// they answer on. Other sites can share the address, so the words say what the address is, not what the agent wanted.
func signInHint(ctx context.Context, sum *endSummary) string {
	if sum == nil || sum.rc == nil || len(sum.rc.Command) == 0 || !stderrIsTerminal() {
		return ""
	}
	a := agentknow.ByProgram(filepath.Base(sum.rc.Command[0]))
	if a == nil || a.SignInCommand == "" {
		return ""
	}
	before := "Sign in before the next one: " + a.SignInCommand + `, press c, choose Login, then "Log in again"`
	if slices.ContainsFunc(sum.rc.Refusals.List, func(r receipt.Refusal) bool { return signInListen(a, r) }) {
		return a.Display + " cannot sign in inside a run. " + before
	}
	refused := refusedDestinations(sum.rc)
	ctx, cancel := context.WithTimeout(ctx, signInLookup)
	defer cancel()
	for _, h := range a.SignInHosts {
		host, port, err := net.SplitHostPort(h)
		if err != nil || !slices.ContainsFunc(refused, func(d netip.AddrPort) bool { return portIs(d, port) }) {
			continue
		}
		addrs, err := signInResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			continue // offline: no hint
		}
		for _, d := range refused {
			if portIs(d, port) && slices.ContainsFunc(addrs, func(at netip.Addr) bool { return at.Unmap() == d.Addr() }) {
				return "The rules refused a connection to an address of " + a.Display + "'s sign-in page (" + host + ") in this run. " + before
			}
		}
	}
	return ""
}

// signInListen reports whether r is the listen of a's own sign-in, refused.
func signInListen(a *agentknow.Agent, r receipt.Refusal) bool {
	at, err := netip.ParseAddrPort(r.Target)
	return err == nil && r.Kind == string(record.KindNet) && r.Op == "bind" && slices.Contains(a.SignInPorts, at.Port())
}

func portIs(d netip.AddrPort, port string) bool {
	p, err := net.LookupPort("tcp", port) // a number: no lookup
	return err == nil && int(d.Port()) == p
}

// refusedDestinations are the addresses of the connections the default deny refused, from the receipt's list.
func refusedDestinations(rc *receipt.Receipt) []netip.AddrPort {
	var out []netip.AddrPort
	for _, r := range rc.Refusals.List {
		if r.Kind != string(record.KindNet) || r.Rule != agent.UnmatchedRule {
			continue
		}
		at := r.Target
		if i := strings.LastIndex(at, " ("); i >= 0 {
			at = strings.TrimSuffix(at[i+2:], ")") // "host (ip:port)"
		}
		if d, err := netip.ParseAddrPort(at); err == nil {
			out = append(out, netip.AddrPortFrom(d.Addr().Unmap(), d.Port()))
		}
	}
	return out
}
