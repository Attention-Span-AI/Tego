// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"slices"
	"strings"
	"testing"
)

// TestProposalKeepsAKnownAgentsSignIns (ADR 0067 D5): a run whose command is an agent the agent table knows is proposed
// with env.keep naming that agent's sign-in variables, the list tego setup writes, so the first enforced run of the
// proposal still hands the agent its own key; the header says what the section holds. A program the table does not
// know gets no env section, and the temporary folder's env.set stands beside the keep.
func TestProposalKeepsAKnownAgentsSignIns(t *testing.T) {
	for command, want := range map[string][]string{
		"claude":                    {"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY"},
		"/home/u/.local/bin/claude": {"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY"},
		"codex":                     {"OPENAI_API_KEY", "CODEX_API_KEY"},
		"pi":                        {"ANTHROPIC_API_KEY", "ANTHROPIC_OAUTH_TOKEN", "OPENAI_API_KEY"},
		"make":                      nil,
	} {
		r := newRun(t, ws, command, "-p", "x")
		r.open(ws+"/out/a.o", wronly|creat)
		p := r.propose(Options{})
		c := p.Contract()
		contract := load(t, c)
		if !slices.Equal(contract.Env.Keep, want) {
			t.Errorf("%s: env.keep = %v, want %v\n%s", command, contract.Env.Keep, want, c)
		}
		if contract.Env.Pass != nil {
			t.Errorf("%s: env.pass = %v: the proposal leaves env as open as it was", command, contract.Env.Pass)
		}
		header := strings.Join(p.leftOut(), "\n")
		if want == nil {
			if strings.Contains(c, "\nenv:") || !strings.Contains(header, "env: there is no env section") {
				t.Errorf("%s: an env section or the wrong header line:\n%s", command, c)
			}
			continue
		}
		if !strings.Contains(header, "env: the section only keeps the sign-in variables of ") ||
			!strings.Contains(header, "("+strings.Join(want, ", ")+"; their values reach the agent when they are set) and has no env.pass, so env stays open") {
			t.Errorf("%s: the header does not say what env.keep holds:\n%s", command, header)
		}
		if said := strings.Join(p.Warnings(), "\n"); strings.Contains(said, "no env section") || !strings.Contains(said, "with no env.pass list every variable") {
			t.Errorf("%s: the warning beside a proposal with an env section:\n%s", command, said)
		}
	}

	r := newRun(t, ws, "claude")
	r.open(ws+"/out/a.o", wronly|creat)
	r.open("/tmp/nix-shell.jwKfXm/cc1.s", wronly|creat)
	p := r.propose(Options{})
	contract := load(t, p.Contract())
	if len(contract.Env.Keep) != 2 || len(contract.Env.Set) != 4 {
		t.Errorf("keep %v and set %v, want both\n%s", contract.Env.Keep, contract.Env.Set, p.Contract())
	}
	if header := strings.Join(p.leftOut(), "\n"); !strings.Contains(header, "when they are set), sets the four temporary-folder variables (TMPDIR, TMP, TEMP, TEMPDIR) and has no env.pass") {
		t.Errorf("the header does not name both:\n%s", header)
	}
}
