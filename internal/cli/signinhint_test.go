// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/check/receipt"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	receiptspec "github.com/attention-span-ai/tego/pkg/spec/receipt"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

type standInResolver struct {
	addrs []netip.Addr
	err   error
	mu    sync.Mutex // the names of one change are looked up all at once
	asked []string
}

func (r *standInResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, host)
	return r.addrs, r.err
}

// TestRefusedSignInSaysToSignInBeforeTheRun: a run of Codex that was refused a connection to its own sign-in host, or the
// listen its sign-in makes, ends with the command that signs it in, and nothing is looked up or said for any other run.
func TestRefusedSignInSaysToSignInBeforeTheRun(t *testing.T) {
	oldTerminal, oldResolver := stderrIsTerminal, signInResolver
	t.Cleanup(func() { stderrIsTerminal, signInResolver = oldTerminal, oldResolver })
	const before = "Sign in before the next one: tego setup, press c, choose Login, then \"Log in again\"\n"
	const page = "The rules refused a connection to an address of Codex's sign-in page (auth.openai.com) in this run. " + before
	const listen = "Codex cannot sign in inside a run. " + before
	refusal := func(target, rule string) receiptspec.Refusal {
		return receiptspec.Refusal{Kind: string(record.KindNet), Op: "connect", Target: target, Rule: rule}
	}
	bind := func(target string) receiptspec.Refusal {
		return receiptspec.Refusal{Kind: string(record.KindNet), Op: "bind", Target: target, Rule: agent.UnmatchedRule}
	}
	unmatched := agent.UnmatchedRule
	for name, tc := range map[string]struct {
		command  string
		refused  receiptspec.Refusal
		piped    bool
		offline  bool
		want     bool
		lookedUp bool
	}{
		"its address":         {"codex", refusal("192.0.2.7:443", unmatched), false, false, true, true},
		"IPv6":                {"/opt/bin/codex", refusal("[2001:db8::7]:443", unmatched), false, false, true, true},
		"with the host named": {"codex", refusal("auth.openai.com (192.0.2.7:443)", unmatched), false, false, true, true},
		"another address":     {"codex", refusal("192.0.2.8:443", unmatched), false, false, false, true},
		"another port":        {"codex", refusal("192.0.2.7:80", unmatched), false, false, false, false},
		"an entry refused it": {"codex", refusal("192.0.2.7:443", "live.block[net:192.0.2.7:443]"), false, false, false, false},
		"another agent":       {"python3", refusal("192.0.2.7:443", unmatched), false, false, false, false},
		"no name service":     {"codex", refusal("192.0.2.7:443", unmatched), false, true, false, true},
		"not a terminal":      {"codex", refusal("192.0.2.7:443", unmatched), true, false, false, false},
		"its listen":          {"codex", bind("127.0.0.1:1455"), false, true, true, false},
		"a server's listen":   {"codex", bind("127.0.0.1:3000"), false, false, false, false},
		"another's listen":    {"python3", bind("127.0.0.1:1455"), false, false, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			stderrIsTerminal = func() bool { return !tc.piped }
			r := &standInResolver{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8::7")}}
			if tc.offline {
				r.addrs, r.err = nil, errors.New("no route")
			}
			signInResolver = r
			rc := &receipt.Receipt{Receipt: receiptspec.Receipt{Command: []string{tc.command, "--no-daemon"},
				Refusals: receiptspec.Refusals{Total: 1, List: []receiptspec.Refusal{tc.refused}}}}
			var b strings.Builder
			printRunEnd(runOptions{contract: "codex"}, &agent.RuleTable{Contract: &agent.Contract{Name: "codex"}},
				tegoruntime.Result{RunID: "r-1", Reason: record.RunEndExit}, &endSummary{run: "r-1", rc: rc}, nil, &b)
			says := map[string]string{"connect": page, "bind": listen}[tc.refused.Op]
			if got := strings.Contains(b.String(), says); got != tc.want {
				t.Errorf("said %v, want %v:\n%s", got, tc.want, b.String())
			}
			if slices.Contains(r.asked, "auth.openai.com") != tc.lookedUp {
				t.Errorf("looked up %q, want the sign-in page's host among them: %v", r.asked, tc.lookedUp)
			}
		})
	}
}

// TestTheOtherAgentsHaveTheLineToo: a refused sign-in of Claude Code or Pi, whose address no rule names either, ends with
// the way to sign in and not with one to open the sign-in's address.
func TestTheOtherAgentsHaveTheLineToo(t *testing.T) {
	oldTerminal, oldResolver := stderrIsTerminal, signInResolver
	t.Cleanup(func() { stderrIsTerminal, signInResolver = oldTerminal, oldResolver })
	stderrIsTerminal = func() bool { return true }
	signInResolver = &standInResolver{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.7")}}
	for _, tc := range []struct{ command, op, target, want string }{
		{"claude", "connect", "192.0.2.7:443", "an address of Claude Code's sign-in page (platform.claude.com) in this run. Sign in before the next one: tego setup"},
		{"pi", "connect", "192.0.2.7:443", "an address of Pi's sign-in page (platform.claude.com) in this run. Sign in before the next one: tego setup"},
		{"pi", "bind", "127.0.0.1:53692", "Pi cannot sign in inside a run. Sign in before the next one: tego setup"},
	} {
		sum := &endSummary{run: "r-1", rc: &receipt.Receipt{Receipt: receiptspec.Receipt{Command: []string{tc.command},
			Refusals: receiptspec.Refusals{Total: 1, List: []receiptspec.Refusal{{Kind: string(record.KindNet), Op: tc.op, Target: tc.target, Rule: agent.UnmatchedRule}}}}}}
		var b strings.Builder
		printRunEnd(runOptions{contract: "bot"}, &agent.RuleTable{Contract: &agent.Contract{Name: "bot"}},
			tegoruntime.Result{RunID: "r-1", Reason: record.RunEndExit}, sum, nil, &b)
		if out := b.String(); !strings.Contains(out, tc.want) || strings.Contains(out, "tego allow") {
			t.Errorf("%s, a refused %s: want %q and no tego allow:\n%s", tc.command, tc.op, tc.want, out)
		}
	}
}

// TestTheWayTheLineNamesIsTheGuides: with a login saved, tego setup shows the start screen, whose Enter would use that
// login once more; each step the line names is there, in that order, and ends at a new sign-in.
func TestTheWayTheLineNamesIsTheGuides(t *testing.T) {
	for _, tc := range []struct{ agent, asks string }{
		{"claude", "How do you want to log in to Claude Code?"},
		{"codex", "How do you want to log in to Codex?"},
	} {
		w := newAgentWorld(t)
		saveCodexLogin(t, w.Home)
		if err := os.MkdirAll(filepath.Join(w.Home, ".config/tego"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(w.Home, agentEnvRel), []byte("CLAUDE_CODE_OAUTH_TOKEN='made-up'\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, out, _ := w.first(t, tc.agent, "c\n3\n2\n")
		inOrder(t, out, "saved on this computer", "c changes something", "3. Login", "2. Log in again", tc.asks)
	}
}

// TestOperationsNamesTheSignInLookups: Tego's page says every connection it makes itself, so the hosts looked up for the
// line above are on it, in the section on Tego's own network traffic.
func TestOperationsNamesTheSignInLookups(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "OPERATIONS.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, part, found := strings.Cut(string(b), "\n## Tego's own network traffic\n")
	part, _, _ = strings.Cut(part, "\n## ")
	if !found {
		t.Fatal("docs/OPERATIONS.md has no section on Tego's own network traffic")
	}
	for _, a := range agentknow.Agents {
		for _, h := range a.SignInHosts {
			host, _, err := net.SplitHostPort(h)
			if err != nil || !strings.Contains(part, "`"+host+"`") {
				t.Errorf("the lookup of %s for %s is not named there (%v)", h, a.Display, err)
			}
		}
	}
}
