// SPDX-License-Identifier: AGPL-3.0-only

package rule

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/reason"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// Action is what the next run does with the action the event shows.
type Action string

// The three actions.
const (
	Block Action = "block"
	Ask   Action = "ask"
	Allow Action = "allow"
)

// Kind is what the event did, as a rule sees it.
type Kind string

// The kinds of event a rule can be made from.
const (
	KindRead  Kind = "read"
	KindWrite Kind = "write" // a write, create, delete, rename, mkdir, chmod and the like
	KindExec  Kind = "exec"
	KindNet   Kind = "net"
)

// Target is what an event names: the one path, program or destination a rule from it may name.
type Target struct {
	Kind Kind
	// Path is the absolute file path (read, write) or the program's image path (exec).
	Path string
	// Dest is the destination as net.allow spells it (host:port, ip:port or unix:<path>).
	Dest string
	// Proto is the connection's protocol ("tcp", "udp"), when the event states it.
	Proto string
	// Op is the event's operation (open, unlink, connect, exec, ...).
	Op string
	// Refused is whether the run was refused the action (or held it and did not do it).
	Refused bool
	// Rule is the rule that decided, as the event spells it ("fs.deny_read[../secrets/]", "exec[sh]", "net[h:443]").
	Rule string
	// Argv is an exec's argument vector, when the event carries it.
	Argv []string
	// ArgvCut is the line's argv_truncated: its argv was cut at the recorder's budget, so its last word may be part of
	// one and it may stop before the command that was decided.
	ArgvCut bool
}

// listenEntry is the net.listen entry for what a bind or listen line names.
func listenEntry(p record.NetPayload) string {
	if p.Proto == "unix" {
		return p.Dst
	}
	return p.Proto + "://" + p.Dst
}

// OwnServersHint says that net.own_servers: true may be the rule to write for e, a refused listen or connect of TCP on this
// computer: a rule for the one port does not fit a server that gets another at its next start. "" for any other line, and
// for a port the line says a program outside the run listens on, which the key does not open.
func OwnServersHint(e *record.Event) string {
	if e == nil || e.Reason != record.ReasonNetNotAllowed || e.Rule != "unmatched" {
		return ""
	}
	var dst, what string
	switch e.Kind {
	case record.KindNet:
		var p record.NetPayload
		if e.Verdict != record.VerdictRefused || e.DecodePayload(&p) != nil || p.Proto != agent.ProtoTCP {
			return ""
		}
		dst, what = p.Dst, p.What
	case record.KindRefused:
		var p record.RefusedPayload
		if e.DecodePayload(&p) != nil || p.Op != "connect" && p.Op != "bind" && p.Op != "listen" {
			return ""
		}
		dst, what = p.Target, p.What
	}
	ap, err := netip.ParseAddrPort(dst)
	// This line does not name its protocol, and a refused connect to a loopback port 53 is a name lookup over UDP.
	if lookup := e.Kind == record.KindRefused && ap.Port() == 53; err != nil || what != "" || lookup || !agent.OwnServerBind(ap.Addr()) {
		return ""
	}
	return "if this is a server the agent starts itself, write own_servers: true under net: in the rules file: " +
		"the agent may then run servers on this computer, on any port, and connect to them " +
		"(at the Basic level, which needs no root)"
}

// noListenRule is the answer for a line about a port or a socket the program opened at dst: no rule is made from it, and
// what a person can write, entry being the one that opens dst alone.
func noListenRule(e *record.Event, dst, entry string) error {
	how := "write it into the rules file by hand, under net:, as " + entry
	if hint := OwnServersHint(e); hint != "" {
		how = hint + "; to open this port alone, write " + entry + " there"
	}
	return fmt.Errorf("%w: the program asked to listen on %s, and Tego makes no rule for that from an event yet; %s",
		ErrUnsupported, reason.Show(dst), how)
}

// What is the target as a person reads it: the path, the program or the destination.
func (t Target) What() string {
	if t.Kind == KindNet {
		return t.Dest
	}
	return t.Path
}

// because is why the action was refused, for a sentence's brackets: the rule, or that none allows it.
func (t Target) because() string {
	if t.Rule == agent.UnmatchedRule {
		return "no rule allows it"
	}
	return t.Rule
}

// decider is what decided the action, as a sentence says it after "by".
func (t Target) decider() string {
	if t.Rule == agent.UnmatchedRule {
		return "the contract's default"
	}
	return t.Rule
}

// Verb is the action the event shows, in words ("read", "write to", "run", "connect to").
func (t Target) Verb() string {
	switch t.Kind {
	case KindRead:
		return "read"
	case KindWrite:
		return "write to"
	case KindExec:
		return "run"
	}
	return "connect to"
}

// ErrUnsupported is TargetOf's error for an event no rule can be made from (a run_start, a model call, a gap).
var ErrUnsupported = errors.New("no rule can be made from this event")

const (
	oAccmode = 0o3
	oCreat   = 0o100
	oTrunc   = 0o1000
)

// TargetOf reads the target of e: an fs, exec or net event, or a refusal of one of those.
func TargetOf(e *record.Event) (Target, error) {
	t := Target{Rule: e.Rule, Refused: e.Verdict == record.VerdictRefused || e.Verdict == record.VerdictAsk}
	if e.Reason == record.ReasonLandlockTopology {
		return t, fmt.Errorf("%w: the run's own boundary refused the action, and no rule opens that", ErrUnsupported)
	}
	switch e.Kind {
	case record.KindFS:
		var p record.FSPayload
		if err := e.DecodePayload(&p); err != nil {
			return t, fmt.Errorf("fs event at seq %d: %w", e.Seq, err)
		}
		t.Op, t.Path = p.Op, p.Path
		t.Kind = KindWrite
		if p.Op == "open" && p.Flags&oAccmode == 0 && p.Flags&(oCreat|oTrunc) == 0 {
			t.Kind = KindRead
		}
	case record.KindExec:
		var p struct {
			record.ExecPayload
			ArgvTruncated bool `json:"argv_truncated"` // the supervisor's field on an exec line (spec/record/v1)
		}
		if err := e.DecodePayload(&p); err != nil {
			return t, fmt.Errorf("exec event at seq %d: %w", e.Seq, err)
		}
		t.Kind, t.Op, t.Path, t.Argv, t.ArgvCut = KindExec, "exec", p.Path, p.Argv, p.ArgvTruncated
	case record.KindNet:
		var p record.NetPayload
		if err := e.DecodePayload(&p); err != nil {
			return t, fmt.Errorf("net event at seq %d: %w", e.Seq, err)
		}
		if p.Op == "http_request" {
			return t, fmt.Errorf("%w: an HTTP request rule (net.http) is not made from an event yet", ErrUnsupported)
		}
		if p.Op == "bind" || p.Op == "listen" {
			return t, noListenRule(e, p.Dst, "listen: ["+strconv.Quote(listenEntry(p))+"]")
		}
		t.Kind, t.Op, t.Dest, t.Proto = KindNet, "connect", netDest(p), p.Proto
	case record.KindRefused:
		var p record.RefusedPayload
		if err := e.DecodePayload(&p); err != nil {
			return t, fmt.Errorf("refused event at seq %d: %w", e.Seq, err)
		}
		t.Refused, t.Op = true, p.Op
		if t.Rule == "" {
			t.Rule = p.Rule
		}
		switch e.Reason {
		case record.ReasonReadDenied:
			t.Kind, t.Path = KindRead, p.Target
		case record.ReasonWriteOutsideContract, record.ReasonDeleteOutsideContract, record.ReasonRenameOutsideContract,
			record.ReasonMkdirOutsideContract:
			t.Kind, t.Path = KindWrite, p.Target
		case record.ReasonExecNotAllowed:
			if server := reason.RelayedServer(e.Reason, t.Rule); server != "" {
				return t, fmt.Errorf("%w: Tego carries the calls of tool server %s, so it starts through its entry in the file TEGO_MCP_CONFIG names, whatever exec: allows", ErrUnsupported, reason.Show(server))
			}
			t.Kind, t.Path = KindExec, p.Target
		case record.ReasonNetNotAllowed:
			if p.Op == "bind" || p.Op == "listen" {
				return t, noListenRule(e, p.Target, "an entry of listen") // the line does not name its protocol
			}
			t.Kind, t.Dest = KindNet, p.Target
		case record.ReasonAskDenied, record.ReasonAskTimeout, record.ReasonAskUnavailable, record.ReasonAskUnreadable:
			if err := askedTarget(&t, p); err != nil {
				return t, fmt.Errorf("%w: %s %s refusal: %v", ErrUnsupported, article(string(e.Reason)), e.Reason, err)
			}
		default:
			return t, fmt.Errorf("%w: %s %s refusal", ErrUnsupported, article(string(e.Reason)), e.Reason)
		}
	case record.KindSSLRequest:
		return t, fmt.Errorf("%w: a model request's rule is not made from its request line yet", ErrUnsupported)
	default:
		return t, fmt.Errorf("%w: %s %s line", ErrUnsupported, article(string(e.Kind)), e.Kind)
	}
	if t.Kind != KindNet && (t.Path == "" || !path.IsAbs(t.Path)) {
		return t, fmt.Errorf("%w: the event names no absolute path", ErrUnsupported)
	}
	if t.Kind == KindNet {
		if t.Dest == "" {
			return t, fmt.Errorf("%w: the event names no destination", ErrUnsupported)
		}
		t.Dest = unzoned(t.Dest)
	}
	return t, nil
}

// askedTarget reads the target of a refusal an ask ended in (a person said no, no answer came in time, or the ask
// could not be made): the rule's family says what was asked about (fs.ask_read a read, fs.ask a write, net.ask a
// connection), and a network operation says so where the rule is not an ask entry's (a gate's).
func askedTarget(t *Target, p record.RefusedPayload) error {
	key, entry, _ := ruleEntry(t.Rule)
	switch {
	case key == "fs.ask_read":
		t.Kind, t.Path = KindRead, p.Target
	case key == "fs.ask":
		t.Kind, t.Path = KindWrite, p.Target
	case p.Op == "http_request":
		return errors.New("an HTTP request rule (net.http) is not made from an event yet")
	case key == "net.ask":
		t.Kind, t.Dest = KindNet, p.Target
		if t.Dest == "" {
			t.Dest = entry
		}
	case p.Op == "connect" || p.Op == "first_write" || p.Op == "send":
		t.Kind, t.Dest = KindNet, p.Target
	default:
		return fmt.Errorf("its rule %q names no ask list a rule can change", t.Rule)
	}
	return nil
}

// article is "a" or "an" for the word w.
func article(w string) string {
	if w != "" && strings.ContainsRune("aeiouAEIOU", rune(w[0])) {
		return "an"
	}
	return "a"
}

// netDest is the destination as a net.allow entry spells it: the host name the run asked for when the record has
// one, with the port, else the address it connected to. A literal IPv6 entry's host is its address, and the port pasted
// after that gives 2001:db8::1:443, another address and no port, so its dst, bracketed, is the spelling.
func netDest(p record.NetPayload) string {
	if strings.HasPrefix(p.Dst, "unix:") || p.Host == "" || strings.Contains(p.Host, ":") {
		return p.Dst
	}
	i := strings.LastIndexByte(p.Dst, ':')
	if i < 0 {
		return p.Dst
	}
	return p.Host + p.Dst[i:]
}

// AskEntry is the net.ask entry for dest over proto, "tcp" or "udp". An entry with no protocol names both, and a name
// lookup connects a UDP socket to each address of a host, so a person would be asked once for each of them before the
// connection itself. A dest that names a protocol or a unix socket, and one whose proto is not known, is its own entry.
func AskEntry(dest, proto string) string {
	if proto != agent.ProtoTCP && proto != agent.ProtoUDP || strings.Contains(dest, "://") || strings.HasPrefix(dest, "unix:") {
		return dest
	}
	return proto + "://" + dest
}

// unzoned is dest without the scope id a line keeps from its connect, which every connect to a link-local address has
// to pass: a net entry cannot hold one, since no tier matches on it (agent.ParseEndpoint), and a live block never does.
func unzoned(dest string) string {
	ap, err := netip.ParseAddrPort(dest)
	if err != nil || ap.Addr().Zone() == "" {
		return dest
	}
	return netip.AddrPortFrom(ap.Addr().WithZone(""), ap.Port()).String()
}

// Actions are the actions the contract grammar has for k, in the order a page offers them. exec.ask is reserved and
// refuses every match (ADR 0048 (5)), so an exec offers block and allow only.
func Actions(k Kind) []Action {
	if k == KindExec {
		return []Action{Block, Allow}
	}
	return []Action{Block, Ask, Allow}
}

// ruleEntry splits an event's rule into its contract key and the entry it names: "fs.deny_read[../s/]" is
// ("fs.deny_read", "../s/"), "exec[sh]" ("exec.allow", "sh"), "net[h:443]" ("net.allow", "h:443").
func ruleEntry(rule string) (key, entry string, ok bool) {
	i := strings.IndexByte(rule, '[')
	if i < 0 || !strings.HasSuffix(rule, "]") {
		return "", "", false
	}
	key, entry = rule[:i], rule[i+1:len(rule)-1]
	switch key {
	case "exec":
		key = "exec.allow"
	case "net":
		key = "net.allow"
	}
	return key, entry, true
}
