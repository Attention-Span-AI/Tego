// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// NetModeOpen is net.mode's one value: `net: {mode: open}` allows every destination, the state a contract with no
// net: section had before ADR 0179.
const NetModeOpen = "open"

// netDefault settles the merged contract's net: section (ADR 0179). No file of the chain wrote net: — the section is
// then `net: {}` with an allow entry for each models[] endpoint the agent may reach directly, so the run reaches
// its name lookups, Tego's own endpoints and its model hosts and nothing else. The top-level contract wrote
// `net: {mode: open}` — Net becomes nil, the unrestricted state every component reads (RuleTable.NetUnrestricted).
// Both forms leave every other component as it was: they see a net: section, or none.
func (l *loader) netDefault(c *Contract) {
	if c.Net == nil && l.recorded {
		c.netLegacy = true
		return
	}
	if c.Net == nil {
		c.Net, c.netDefault = &NetSection{}, true
		if c.origins == nil {
			c.origins = origins{}
		}
		for _, e := range defaultModelEntries(c) {
			c.origins["net.allow."+strconv.Itoa(len(c.Net.Allow))] = e.at
			c.Net.Allow = append(c.Net.Allow, e.raw)
		}
		return
	}
	if c.Net.Mode != NetModeOpen {
		return // no mode, or one the schema refused already
	}
	at := c.origins["net.mode"]
	if len(l.profileNet) > 0 {
		l.ds.errorf(at, CodeContradiction, "net: {mode: open} cannot open what the net: section of profile %s restricts", l.profileNet[0]).
			fix("remove mode: open, or stop extending %s", l.profileNet[0])
		return
	}
	rest := *c.Net
	rest.Mode = ""
	if !reflect.ValueOf(rest).IsZero() {
		l.ds.errorf(at, CodeContradiction, "net: {mode: open} allows every destination, so it takes no other net: key").
			fix("remove mode: open to keep the other keys, or remove the other keys")
		return
	}
	c.Net = nil
	for k := range c.origins {
		if k == "net" || strings.HasPrefix(k, "net.") {
			delete(c.origins, k)
		}
	}
}

// modelEntry is a net.allow entry the default section makes for a models[] endpoint, placed at that entry.
type modelEntry struct {
	raw string
	at  Pos
}

// defaultModelEntries are the models[] endpoints a run under the default section reaches directly: every one, unless
// the contract pins capture: forwarder, which reaches them on the run's behalf through its own listener. Under
// capture auto they are listed too, since the machine may give uprobe, where the agent connects itself; where it
// gives the forwarder, the models[] guard refuses a direct connect whatever net.allow says (SEMANTICS §5).
func defaultModelEntries(c *Contract) []modelEntry {
	if c.Capture == CaptureForwarder {
		return nil
	}
	var out []modelEntry
	for i, m := range c.Models {
		if m.Host == "" || m.Port < 1 || m.Port > 65535 {
			continue // validateModels reports it
		}
		// A models: host may be a bracketed IPv6 literal, which JoinHostPort brackets itself.
		raw := net.JoinHostPort(strings.TrimSuffix(strings.TrimPrefix(m.Host, "["), "]"), strconv.Itoa(m.Port))
		if slices.ContainsFunc(out, func(e modelEntry) bool { return e.raw == raw }) {
			continue
		}
		out = append(out, modelEntry{raw: raw, at: c.origins["models."+strconv.Itoa(i)]})
	}
	return out
}

// NetDefaulted reports whether the contract's net: section is the default Load made, no file of the chain having
// written one (ADR 0179).
func (c *Contract) NetDefaulted() bool { return c != nil && c.netDefault }
