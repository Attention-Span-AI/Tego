// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/mcptools"
	"github.com/attention-span-ai/tego/internal/runlock"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/internal/runtime/mcprelay"
	"github.com/attention-span-ai/tego/internal/runtime/source"
	"github.com/attention-span-ai/tego/pkg/policy/mcptool"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func init() { register(cmdMCP) }

// mcpJSONVersion is the version of `tego mcp tools --json`.
const mcpJSONVersion = 1

// mcpStdin is where a loosening's y/N is read; a test replaces it.
var mcpStdin io.Reader = os.Stdin

// mcpBeforeLock runs between a switch's read of the overlay and the writers' lock; nil but in tests, which move the
// overlay there.
var mcpBeforeLock func()

// cmdMCP is `tego mcp <tools|allow|ask|deny|reset|relay> ...` (ADR 0126 §4, §6): the live per-tool MCP switches of a
// running run, and the relay shim the run's MCP client starts in place of a relayed stdio server.
//
//	tego mcp tools <run> [--json]                     each relayed server's tools, the decision now and where it comes from
//	tego mcp allow|ask|deny <run> <server> <tool> [--yes]   a live switch for the rest of the run
//	tego mcp reset <run> <server> <tool> [--yes]      drop the switch: the contract decides again
//	tego mcp relay --server <name> [--run <id>] -- <command...>   the stdio shim (run by the agent's MCP client)
//
// A switch that tightens (to deny, or allow to ask) applies at once, and may come from inside the run itself, as
// tego block may. One that loosens asks y/N unless --yes, and is refused from inside any run: an agent cannot widen
// its own governance (refuseGoverned). On a Locked run a switch to a decision looser than the contract's is refused
// ([locked], ADR 0126 §4): such a run loosens from its next run.
func cmdMCP() Command {
	var (
		asJSON, yes bool
		server, run string
	)
	return Command{
		Name:    "mcp",
		Summary: "per-tool MCP rules of a running run, live: see, allow, ask, deny, reset",
		Usage:   "tools <run> [--json] | allow|ask|deny|reset <run> <server> <tool> [--yes] | relay --server <name> -- <command...>",
		Flags: func(fs *flag.FlagSet) {
			fs.BoolVar(&asJSON, "json", false, "tools: print as JSON")
			fs.BoolVar(&yes, "yes", false, "allow, ask, reset: do not ask before a change that loosens")
			fs.StringVar(&server, "server", "", "relay: the contract's name of the server")
			fs.StringVar(&run, "run", "", "relay: the run id (informational; the relay is the run's own)")
		},
		Run: func(ctx context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
			if fs.NArg() == 0 {
				message(stderr, "", 0, 0, "tego mcp: name a subcommand: tools, allow, ask, deny, reset or relay", codeUsage)
				return identity.ExitUsage
			}
			args := fs.Args()[1:]
			switch sub := fs.Arg(0); sub {
			case "relay":
				sh := &relayShim{server: server, argv: args, in: os.Stdin, out: os.Stdout, stderr: stderr,
					env: os.Getenv, start: startOwnServer}
				return sh.run(ctx)
			case "tools":
				if len(args) != 1 {
					message(stderr, "", 0, 0, "tego mcp tools: exactly <run>", codeUsage)
					return identity.ExitUsage
				}
				return mcpTools(args[0], asJSON, stdout, stderr)
			case mcptool.Allow, mcptool.Ask, mcptool.Deny, "reset":
				if len(args) != 3 {
					message(stderr, "", 0, 0, "tego mcp "+sub+": exactly <run> <server> <tool>", codeUsage)
					return identity.ExitUsage
				}
				return mcpSwitch(ctx, sub, args[0], args[1], args[2], yes, stdout, stderr)
			default:
				message(stderr, "", 0, 0, "tego mcp: unknown subcommand "+record.Printable(sub)+"; use tools, allow, ask, deny, reset or relay", codeUsage)
				return identity.ExitUsage
			}
		},
	}
}

// mcpRelayFor builds the run's MCP relay when the contract puts any server behind it (mcp[].tools), nil otherwise:
// a contract without tools: runs exactly as before (ADR 0126 Consequences). A relay that cannot start is said on a
// line naming cmd.
func mcpRelayFor(rt *agent.RuleTable, log *slog.Logger, cmd string, stderr io.Writer) ([]source.Source, int) {
	if rt.BusinessRulesConfigured() {
		message(stderr, "", 0, 0, cmd+": "+agent.BusinessRulesUnavailable, codeRun)
		return nil, identity.ExitLauncher
	}
	servers := relayedServers(rt.Contract)
	if len(servers) == 0 {
		return nil, identity.ExitOK
	}
	for i := range servers {
		servers[i].Program = rt.MCPServerProgram(servers[i].Name)
	}
	// New pins each stdio server's program here, as the run starts, after compile's checks of its command hold again
	// with the file it pins (ADR 0126, amendment 2026-12-22 (8)).
	s, err := mcprelay.New(mcprelay.Options{Servers: servers, Logger: log, Adjustable: rt.Adjustable(), CheckProgram: rt.RelayProgramCheck})
	if err != nil {
		message(stderr, "", 0, 0, cmd+": MCP relay: "+err.Error(), codeRun)
		return nil, identity.ExitLauncher
	}
	return []source.Source{s}, identity.ExitOK
}

// relayedServers are the contract's mcp[] entries with tools:, as the relay takes them.
func relayedServers(c *agent.Contract) []mcprelay.Server {
	if c == nil {
		return nil
	}
	var out []mcprelay.Server
	for _, s := range c.MCP {
		if !s.Relayed() {
			continue
		}
		var rules mcptool.Rules
		if s.Tools != nil {
			rules = mcptool.Rules{Allow: s.Tools.Allow, Deny: s.Tools.Deny, Ask: s.Tools.Ask}
		}
		out = append(out, mcprelay.Server{Name: s.Name, Command: append([]string(nil), s.Command...), URL: s.URL,
			Rules: rules, BusinessRules: s.BusinessRules != nil})
	}
	return out
}

// mcpRunContract is the run's contract as compiled (its run directory's copy).
func mcpRunContract(dir string) (*agent.Contract, error) {
	path := filepath.Join(dir, "contract.yaml")
	data, err := readCopy(path)
	if err != nil {
		return nil, err
	}
	c, _, err := agent.LoadRecordedBytes(path, data, sealedSources())
	if err != nil {
		return nil, err
	}
	return c, nil
}

// mcpToolRow is one tool of `tego mcp tools`.
type mcpToolRow struct {
	Tool     string `json:"tool"`
	Contract string `json:"contract"`
	Decision string `json:"decision"`
	Rule     string `json:"rule"`
	Live     bool   `json:"live"`
	Calls    int    `json:"calls"`
	Refused  int    `json:"refused"`
	Asked    int    `json:"asked"`
}

// mcpServerRow is one server of `tego mcp tools`.
type mcpServerRow struct {
	Name      string       `json:"name"`
	Transport string       `json:"transport"`
	Relayed   bool         `json:"relayed"`
	Tools     []mcpToolRow `json:"tools"`
}

func mcpTools(ref string, asJSON bool, stdout, stderr io.Writer) int {
	dir, run, code := blockRun("mcp tools", ref, stderr)
	if code != identity.ExitOK {
		return code
	}
	rows, err := mcpState(dir, run)
	if err != nil {
		message(stderr, "", 0, 0, "tego mcp tools: "+readText(err), readCode(err))
		return identity.ExitError
	}
	if asJSON {
		b, _ := json.MarshalIndent(struct {
			V       int            `json:"v"`
			Run     string         `json:"run"`
			Servers []mcpServerRow `json:"servers"`
		}{mcpJSONVersion, run, rows}, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return identity.ExitOK
	}
	if len(rows) == 0 {
		fmt.Fprintf(stdout, "%s declares no MCP servers.\n", run)
		return identity.ExitOK
	}
	for _, s := range rows {
		state := "behind Tego's relay"
		if !s.Relayed {
			state = "not relayed: add tools: to this server in the contract to get switches"
		}
		fmt.Fprintf(stdout, "%s (%s) %s\n", s.Name, s.Transport, state)
		for _, t := range s.Tools {
			live := ""
			if t.Live {
				live = " (live switch)"
			}
			fmt.Fprintf(stdout, "  %-28s %-5s%s  contract %-5s  calls %d  refused %d  asked %d  %s\n", record.Printable(t.Tool),
				t.Decision, live, t.Contract, t.Calls, t.Refused, t.Asked, t.Rule)
		}
	}
	return identity.ExitOK
}

// mcpState is each declared server with its tools: the ones seen in a tools/list, named by the contract, switched
// live, or called, each with its decision now (pkg/policy/mcptool, the relay's own) and its counts from the ledger.
func mcpState(dir, run string) ([]mcpServerRow, error) {
	c, err := mcpRunContract(dir)
	if err != nil {
		return nil, err
	}
	o, err := mcptools.Read(dir, run)
	if errors.Is(err, os.ErrNotExist) {
		o, err = mcptools.New(run), nil
	}
	if err != nil {
		return nil, err
	}
	seen, _ := mcptools.ReadSeen(dir)
	counts, err := mcpCounts(dir)
	if err != nil {
		return nil, err
	}
	return mcpRows(c, o, seen, counts), nil
}

// mcpKey names a tool of a server.
type mcpKey struct{ server, tool string }

// mcpToolCounts is what the ledger says of the MCP tools a run used: calls the relay let through, calls it refused,
// requests that asked a person, and every tool any of them names.
type mcpToolCounts struct {
	calls, refused, asked map[mcpKey]int
	known                 map[mcpKey]bool
}

// mcpCounts counts the run's tool calls from its record. The counts are best effort: a record that cannot be read
// leaves them at zero. A record that is not whole is not that: its counts would read as the run's, so it is said
// (ledger.ErrNotWhole).
func mcpCounts(dir string) (mcpToolCounts, error) {
	n := mcpToolCounts{calls: map[mcpKey]int{}, refused: map[mcpKey]int{}, asked: map[mcpKey]int{}, known: map[mcpKey]bool{}}
	var notWhole error
	rd, rerr := ledger.OpenReader(dir)
	if errors.Is(rerr, ledger.ErrNotWhole) {
		return n, rerr
	}
	if rerr == nil {
		for e, err := range rd.Iter() {
			if err != nil {
				if errors.Is(err, ledger.ErrNotWhole) {
					notWhole = err
				}
				break
			}
			n.add(e)
		}
		_ = rd.Close()
	}
	return n, notWhole
}

// add counts one event: a relayed call, or a request to ask a person about a tool.
func (n mcpToolCounts) add(e *record.Event) {
	switch {
	case e.Kind == record.KindMCP && e.Source == record.SourceProxy:
		var p record.MCPPayload
		if e.DecodePayload(&p) != nil || p.Tool == "" {
			return
		}
		k := mcpKey{p.Name, p.Tool}
		n.known[k] = true
		if e.Verdict == record.VerdictAllow {
			n.calls[k]++
		} else {
			n.refused[k]++
		}
	case e.Kind == record.KindAsk:
		var p struct {
			Op     string `json:"op"`
			Target string `json:"target"`
		}
		if e.DecodePayload(&p) != nil || p.Op != mcprelay.OpMCPTool {
			return
		}
		if s, t, ok := strings.Cut(p.Target, " "); ok {
			n.asked[mcpKey{s, t}]++
			n.known[mcpKey{s, t}] = true
		}
	}
}

// mcpRows is a row per declared server, each tool in name order.
func mcpRows(c *agent.Contract, o *mcptools.Overlay, seen map[string][]string, n mcpToolCounts) []mcpServerRow {
	var out []mcpServerRow
	for _, s := range c.MCP {
		row := mcpServerRow{Name: s.Name, Transport: mcprelay.TransportStdio, Relayed: s.Relayed()}
		if s.URL != "" {
			row.Transport = mcprelay.TransportHTTP
		}
		rules := mcptool.Rules{}
		names := map[string]bool{}
		if s.Tools != nil {
			rules = mcptool.Rules{Allow: s.Tools.Allow, Deny: s.Tools.Deny, Ask: s.Tools.Ask}
			for _, l := range [][]string{s.Tools.Allow, s.Tools.Deny, s.Tools.Ask} {
				for _, t := range l {
					names[t] = true
				}
			}
		}
		for _, t := range seen[s.Name] {
			names[t] = true
		}
		for _, e := range o.Tools {
			if e.Server == s.Name {
				names[e.Tool] = true
			}
		}
		for k := range n.known {
			if k.server == s.Name {
				names[k.tool] = true
			}
		}
		sorted := make([]string, 0, len(names))
		for t := range names {
			sorted = append(sorted, t)
		}
		sort.Strings(sorted)
		for _, t := range sorted {
			live := ""
			if e, ok := o.Lookup(s.Name, t); ok && s.Relayed() {
				live = e.Decision
			}
			now := mcptool.Decide(rules, live, s.Name, t)
			if !s.Relayed() {
				now = mcptool.Result{Decision: mcptool.Allow, Rule: "mcp[" + s.Name + "]"}
			}
			k := mcpKey{s.Name, t}
			row.Tools = append(row.Tools, mcpToolRow{Tool: t, Contract: mcptool.Contract(rules, s.Name, t).Decision,
				Decision: now.Decision, Rule: now.Rule, Live: live != "", Calls: n.calls[k], Refused: n.refused[k], Asked: n.asked[k]})
		}
		out = append(out, row)
	}
	return out
}

// mcpSwitch is allow, ask, deny and reset.
func mcpSwitch(ctx context.Context, sub, ref, server, tool string, yes bool, stdout, stderr io.Writer) int {
	name := "mcp " + sub
	if !mcptools.ValidName(server) || !mcptools.ValidName(tool) {
		message(stderr, "", 0, 0, "tego "+name+": a server or tool name is ^[A-Za-z0-9_.:/-]{1,128}$", codeUsage)
		return identity.ExitUsage
	}
	dir, run, code := blockRun(name, ref, stderr)
	if code != identity.ExitOK {
		return code
	}
	s := &mcpSwitchCall{name: name, sub: sub, dir: dir, run: run, server: server, tool: tool, yes: yes, stdout: stdout, stderr: stderr}
	if code, stop := s.loadRules(); stop {
		return code
	}
	held, _, err := runlock.ProbeLock(dir)
	if err != nil {
		return liveRunFailed(name, dir, err, stderr)
	}
	if !held {
		message(stderr, "", 0, 0, fmt.Sprintf("tego %s: %s is not running, so a live switch would apply to nothing; "+
			"change the contract's mcp tools for its next run", name, run), codeNotRunning)
		return identity.ExitFinding
	}
	o, err := mcptools.Read(dir, run)
	if errors.Is(err, os.ErrNotExist) {
		o, err = mcptools.New(run), nil
	}
	if err != nil {
		message(stderr, "", 0, 0, "tego "+name+": "+err.Error(), codeIO)
		return identity.ExitError
	}
	from := s.current(o)
	to := sub
	if sub == "reset" {
		to = mcptool.Contract(s.rules, server, tool).Decision
	}
	if code, stop := s.refuseUnsafe(held, to); stop {
		return code
	}
	confirmed, code, stop := s.confirmLoosening(from, to)
	if stop {
		return code
	}
	if mcpBeforeLock != nil {
		mcpBeforeLock()
	}
	from, changed, stale, err := s.update(ctx, from, to, confirmed)
	if err == nil && stale {
		message(stderr, "", 0, 0, fmt.Sprintf("tego %s: %s %s moved to %s while this ran, so making it %s now needs your "+
			"confirmation; run it again", name, server, record.Printable(tool), from.Decision, to), codeUsage)
		return identity.ExitFinding
	}
	if err != nil {
		message(stderr, "", 0, 0, "tego "+name+": "+err.Error(), codeIO)
		return identity.ExitError
	}
	s.report(from, to, changed)
	return identity.ExitOK
}

// mcpSwitchCall is one live switch of an MCP tool: which tool of which run, and what the contract says of its server.
type mcpSwitchCall struct {
	name, sub, dir, run, server, tool string
	yes                               bool
	rules                             mcptool.Rules // the server's allow, deny and ask lists in the run's contract
	stdout, stderr                    io.Writer
}

// loadRules reads the run's contract and takes the named server's tool rules from it. A server the contract does not
// declare, or one that is not behind Tego's relay, has no switches.
func (s *mcpSwitchCall) loadRules() (code int, stop bool) {
	c, err := mcpRunContract(s.dir)
	if err != nil {
		// A run launched with sudo has a folder that is root's alone: the contract is the first file the person cannot open.
		return liveRunFailed(s.name, s.dir, fmt.Errorf("the run's contract: %w", err), s.stderr), true
	}
	var decl *agent.MCPServer
	for i := range c.MCP {
		if c.MCP[i].Name == s.server {
			decl = &c.MCP[i]
		}
	}
	switch {
	case decl == nil:
		message(s.stderr, "", 0, 0, fmt.Sprintf("tego %s: run %s declares no MCP server %s", s.name, s.run, record.Printable(s.server)), codeUsage)
		return identity.ExitUsage, true
	case !decl.Relayed():
		message(s.stderr, "", 0, 0, fmt.Sprintf("tego %s: server %s is not behind Tego's relay in run %s, so it has no switches; "+
			"add tools: {} to its mcp entry in the contract for the next run", s.name, s.server, s.run), codeUsage)
		return identity.ExitFinding, true
	}
	s.rules = mcptool.Rules{Allow: decl.Tools.Allow, Deny: decl.Tools.Deny, Ask: decl.Tools.Ask}
	return identity.ExitOK, false
}

// current is what decides the tool now: the live switch in o, or the contract.
func (s *mcpSwitchCall) current(o *mcptools.Overlay) mcptool.Result {
	live := ""
	if e, ok := o.Lookup(s.server, s.tool); ok {
		live = e.Decision
	}
	return mcptool.Decide(s.rules, live, s.server, s.tool)
}

// refuseUnsafe refuses a switch the run's fence or its missing approvals cannot honour. A Locked run is never looser
// than its contract while it runs (ADR 0125), so a switch to a decision looser than the contract's is refused
// [locked], in the words a lift of a Locked run gets; one that tightens, or a reset to the contract, is taken, as a
// block and an unblock are. A run_start that cannot be read is refused too, as not known (fail closed;
// liveblock.ErrStarting, or ErrStartUnreadable for a first line this tego does not read), never as Locked.
func (s *mcpSwitchCall) refuseUnsafe(held bool, to string) (code int, stop bool) {
	if mcptool.Loosens(mcptool.Contract(s.rules, s.server, s.tool).Decision, to) {
		if err := liveblock.CheckLoosening(liveTarget(s.run, held, startFacts(s.dir))); err != nil {
			return fenceRefused(s.name, err, s.stderr), true
		}
	}
	if to == mcptool.Ask {
		if _, err := os.Stat(filepath.Join(s.dir, ask.SocketName)); err != nil {
			message(s.stderr, "", 0, 0, fmt.Sprintf("tego %s: run %s has no approvals (its contract has no ask: section), so an "+
				"asked tool would be refused every time; use deny, or allow", s.name, s.run), codeUsage)
			return identity.ExitFinding, true
		}
	}
	return identity.ExitOK, false
}

// confirmLoosening asks for a yes before a switch that loosens what decides the tool now, and refuses one from inside
// a governed run. Any other switch needs no word, except that it may not cross into another run.
func (s *mcpSwitchCall) confirmLoosening(from mcptool.Result, to string) (confirmed bool, code int, stop bool) {
	if !mcptool.Loosens(from.Decision, to) {
		if refuseCrossRun(s.name, s.run, s.stderr) {
			return false, identity.ExitFinding, true
		}
		return false, identity.ExitOK, false
	}
	if refuseGoverned(s.name, s.stderr) {
		return false, identity.ExitFinding, true
	}
	if !s.yes {
		if !askedYes(mcpStdin, s.stdout, fmt.Sprintf("This loosens %s %s in run %s: %s (by %s) becomes %s for the rest of the run.\nGo ahead? [y/N] ",
			s.server, record.Printable(s.tool), s.run, from.Decision, from.Rule, to)) {
			fmt.Fprintln(s.stdout, "Nothing changed.")
			return false, identity.ExitFinding, true
		}
	}
	return true, identity.ExitOK, false
}

// update writes the switch under the writers' lock. What decides the tool is decided again there: the question and
// refuseGoverned were skipped for the decision read before, and a deny made since (from another terminal) must not be
// undone by a loosening nobody confirmed. It returns that decision, whether the switch changed anything, and whether it
// was left undone for want of a confirmation.
func (s *mcpSwitchCall) update(ctx context.Context, from mcptool.Result, to string, confirmed bool) (now mcptool.Result, changed, stale bool, err error) {
	now = from
	by := mcptools.By("cli")
	_, err = mcptools.Update(ctx, s.dir, s.run, func(o *mcptools.Overlay) (bool, error) {
		now = s.current(o)
		if mcptool.Loosens(now.Decision, to) && !confirmed {
			stale = true
			return false, nil
		}
		var err error
		if s.sub == "reset" {
			changed, err = o.Reset(s.server, s.tool, by, time.Now())
		} else {
			changed, err = o.Set(s.server, s.tool, s.sub, by, time.Now())
		}
		return changed, err
	})
	return now, changed, stale, err
}

// report says what the switch did.
func (s *mcpSwitchCall) report(from mcptool.Result, to string, changed bool) {
	switch {
	case !changed && s.sub == "reset":
		fmt.Fprintf(s.stdout, "%s: %s %s had no live switch; the contract decides it (%s)\n", s.run, s.server, record.Printable(s.tool), to)
	case !changed:
		fmt.Fprintf(s.stdout, "%s: %s %s is already %s\n", s.run, s.server, record.Printable(s.tool), to)
	default:
		fmt.Fprintf(s.stdout, "%s: %s %s is now %s (was %s by %s)\n", s.run, s.server, record.Printable(s.tool), to, from.Decision, from.Rule)
		fmt.Fprintln(s.stdout, "The run's relay applies it to the next call, within half a second; the switch lasts for this run.")
	}
}
