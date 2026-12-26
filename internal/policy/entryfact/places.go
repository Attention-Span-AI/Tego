// SPDX-License-Identifier: AGPL-3.0-only

package entryfact

import (
	"fmt"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// maxPlaces bounds the places one entry is read at: a pattern compiles to one row per file it matched.
const maxPlaces = 8

// Facts reads, for each entry, the verdict the compiled table before and the one after give the place the entry
// names. A place is found by the rows whose declared spelling is the entry's, in either table (an entry only one
// table holds still names its place in the other).
//
// An entry no row of either table spells gives one fact with no place and both sides Unknown. A nil table is Unknown
// on its side (the text before did not compile).
//
// own says, for each table, that it was compiled at the tier the run will have (a recorded run's tier, or a tier
// the text pins and the machine gives). A side whose table is not is Unknown: the core answers at one tier, and a
// contract that never ran may run at another.
func Facts(old, new *agent.RuleTable, entries []agentdiff.Entry, own OwnTier) []agentdiff.EntryFact {
	return readFacts(newReader(old, own.Before), newReader(new, own.After), entries)
}

// OwnTier says of each side of a comparison whether its table's tier is the run's own.
type OwnTier struct{ Before, After bool }

// MaxEntries bounds the entries one request asks about: the sixteen edits one request may hold (rule.MaxEdits) and,
// for each, up to three more the live blocks of its sentence look at (a program, an address and a folder some other
// entry may still allow). A request over it is refused, never cut.
const MaxEntries = 64

// Places reads the probes in the two tables, as Facts reads entries: one fact for each place, with a zero Entry. own
// is told as Facts is told it.
func Places(old, new *agent.RuleTable, places []agentdiff.Place, own OwnTier) []agentdiff.EntryFact {
	o, n := newReader(old, own.Before), newReader(new, own.After)
	out := make([]agentdiff.EntryFact, 0, len(places))
	for _, p := range places {
		out = append(out, agentdiff.EntryFact{Op: p.Op, At: p.At, Before: o.side(p.Op, p.At), After: n.side(p.Op, p.At)})
	}
	return out
}

func readFacts(old, new *reader, entries []agentdiff.Entry) []agentdiff.EntryFact {
	var out []agentdiff.EntryFact
	for _, e := range entries {
		op, ok := entryOp(e.Key)
		if !ok {
			why := "this list is not one the facts read"
			out = append(out, agentdiff.EntryFact{Entry: e, Before: unknown(why), After: unknown(why)})
			continue
		}
		places, why := entryPlaces(e, op, old.rt, new.rt)
		if len(places) == 0 {
			out = append(out, agentdiff.EntryFact{Entry: e, Op: op, Before: unknown(why), After: unknown(why)})
			continue
		}
		for _, at := range places {
			out = append(out, agentdiff.EntryFact{Entry: e, Op: op, At: at, Before: old.side(op, at), After: new.side(op, at)})
		}
	}
	return out
}

func entryOp(key string) (agentdiff.Op, bool) {
	switch key {
	case "fs.write", "fs.ask", "fs.deny_write":
		return agentdiff.OpWrite, true
	case "fs.deny_read", "fs.ask_read":
		return agentdiff.OpRead, true
	case "exec.allow":
		return agentdiff.OpRun, true
	case "net.allow", "net.ask":
		return agentdiff.OpConnect, true
	}
	return "", false
}

func unknown(why string) agentdiff.Side { return agentdiff.Side{Verdict: agentdiff.Unknown, Why: why} }

// entryPlaces is the places entry e names in the rows of old and new, each once, and why there are none.
func entryPlaces(e agentdiff.Entry, op agentdiff.Op, old, new *agent.RuleTable) (places []string, why string) {
	for _, rt := range []*agent.RuleTable{old, new} {
		if rt == nil {
			continue
		}
		for _, at := range tablePlaces(rt, e) {
			if !slices.Contains(places, at) {
				places = append(places, at)
			}
		}
	}
	switch {
	case len(places) == 0 && old == nil && new == nil:
		return nil, "there is no compiled table"
	case len(places) == 0 && e.Key == "fs.deny_write":
		return nil, "a deny_write entry outside every write entry and ask scope compiles to no row: every change there is refused already"
	case len(places) == 0 && (netKind(old, e) == kindRange || netKind(new, e) == kindRange):
		return nil, e.Spelling + " names a range of addresses or a unix socket, which is no one place"
	case len(places) == 0 && (netKind(old, e) == kindNotTCP || netKind(new, e) == kindNotTCP):
		return nil, e.Spelling + " is not a tcp entry: its protocol is read in no place here"
	case len(places) == 0 && e.Key == "exec.allow" && strings.Contains(e.Spelling, " "):
		return nil, fmt.Sprintf("%q is a command rule: it allows a command line, decided by its arguments, and compiles to no program row", e.Spelling)
	case len(places) == 0:
		return nil, fmt.Sprintf(agentdiff.NoRowWhy+" %q in %s: another entry may have taken its place, or a pattern matched nothing", e.Spelling, e.Key)
	case len(places) > maxPlaces:
		return nil, e.Spelling + fmt.Sprintf(" compiled to %d places, more than the %d read here", len(places), maxPlaces)
	}
	return places, ""
}

// tablePlaces is the places rt's rows declared as e.Spelling govern.
func tablePlaces(rt *agent.RuleTable, e agentdiff.Entry) []string {
	var out []string
	switch e.Key {
	case "fs.write", "fs.deny_read", "fs.ask_read":
		for _, r := range rt.FS {
			if r.Raw == e.Spelling && !r.BuiltIn && fsKeyOf(r) == e.Key {
				out = append(out, r.Canonical())
			}
		}
	case "fs.ask":
		for _, r := range rt.FSAsk {
			if r.Raw == e.Spelling {
				out = append(out, r.Canonical())
			}
		}
	case "fs.deny_write":
		// A user's deny_write beneath a write entry is a row of DenyWrite; beneath an ask scope, of AskDenyWrite.
		for _, rows := range [][]agent.FSRule{rt.DenyWrite, rt.AskDenyWrite} {
			for _, r := range rows {
				if r.Raw == e.Spelling && !r.BuiltIn {
					out = append(out, r.Canonical())
				}
			}
		}
	case "exec.allow":
		for _, r := range rt.Exec {
			if r.Path != "" && execSpells(r, e.Spelling) {
				out = append(out, r.Path)
			}
		}
	case "net.allow":
		out = netPlaces(rt.Net, e.Spelling)
	case "net.ask":
		out = netPlaces(rt.NetAsk, e.Spelling)
	}
	return out
}

// fsKeyOf is the list an fs row was compiled from, for the three kinds of FS row an entry makes.
func fsKeyOf(r agent.FSRule) string {
	switch {
	case r.Kind == agent.FSWrite:
		return "fs.write"
	case r.Kind == agent.FSDenyRead && r.AskRead:
		return "fs.ask_read"
	case r.Kind == agent.FSDenyRead:
		return "fs.deny_read"
	}
	return ""
}

// execSpells reports whether an exec row came from the entry: its first declared spelling, the path it resolved to,
// or, for a bare name, the name the row is matched by (ByName: several spellings of one program are one row, which
// keeps the first). A row declared by path alone, of another directory, is never taken for a bare name's.
func execSpells(r agent.ExecRule, spelling string) bool {
	if r.Source != "" && !slices.Contains(strings.Split(r.Source, ","), "exec.allow") {
		return false
	}
	return r.Raw == spelling || r.Path == spelling || (!strings.Contains(spelling, "/") && r.ByName && r.Basename == spelling)
}

// netKind says what kind of net entry a spelling is in rt, where it names no place.
type netKindOf int

const (
	kindPlace netKindOf = iota
	kindRange
	kindNotTCP
)

func netKind(rt *agent.RuleTable, e agentdiff.Entry) netKindOf {
	if rt == nil {
		return kindPlace
	}
	for _, r := range append(slices.Clone(rt.Net), rt.NetAsk...) {
		switch {
		case r.Raw != e.Spelling:
		case r.CIDR != nil || r.Proto == agent.ProtoUnix:
			return kindRange
		case !agent.ProtocolMatches(r.Proto, "tcp"):
			return kindNotTCP
		}
	}
	return kindPlace
}

// netPlaces is the "host:port" places of the net rows whose declared spelling is spelling: tcp and any-protocol rows
// that name a host or one address. A range, a unix entry and a udp-only entry name no tcp place.
func netPlaces(rows []agent.NetRule, spelling string) []string {
	var out []string
	for _, r := range rows {
		if r.Raw != spelling || r.CIDR != nil || r.Proto == agent.ProtoUnix || !agent.ProtocolMatches(r.Proto, "tcp") || r.Port <= 0 {
			continue
		}
		host := r.Host
		if host == "" && len(r.IPs) > 0 {
			host = r.IPs[0].String()
		}
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if host != "" {
			out = append(out, fmt.Sprintf("%s:%d", host, r.Port))
		}
	}
	return out
}
