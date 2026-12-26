// SPDX-License-Identifier: AGPL-3.0-only

package setup

// Harness describes a supported init --agent command and the model it uses.
// The command is separate from the YAML so --prompt never becomes shell code.
type Harness struct {
	Name, Summary, Command string
	Argv, Notes            []string
	Contract               string
	// Interactive is how the agent's own interactive program starts (Options.Interactive): its argv, the contract tail
	// that goes with it, and the model host it reaches directly.
	InteractiveArgv     []string
	InteractiveContract string
	InteractiveHost     string
}

// DefaultWrites is what an agent may write when no --write names a folder, and DefaultWritesNote the line that says so.
var DefaultWrites = []string{"./out/"}

const DefaultWritesNote = "  only ./out/ and the generated state folders are writable by default; add --write src/ for a coding task"

// Harnesses lists the supported agents. Keys and login stores are never read by setup.
func Harnesses() []Harness {
	return []Harness{
		{Name: "claude-code", Summary: "Claude Code print mode, with an API key or setup-token", Command: "claude",
			Argv:            []string{"claude", "-p", "--permission-mode", "acceptEdits"},
			Contract:        "\nharness: claude-code\ncapture: forwarder\nrecord: full\nmodels:\n  - {provider: anthropic, host: api.anthropic.com, port: 443}\n",
			InteractiveArgv: []string{"claude"}, InteractiveContract: "\nharness: claude-code\ncapture: off\nrecord: full\n",
			InteractiveHost: "tcp://api.anthropic.com:443",
			Notes:           []string{"  claude-code starts one task in print mode; use --prompt <text> to choose the task", "  claude-code uses ANTHROPIC_API_KEY or CLAUDE_CODE_OAUTH_TOKEN; for a subscription, run claude setup-token outside Tego, then export CLAUDE_CODE_OAUTH_TOKEN with that token", "  for the full-screen interface, use examples/agents/claude-code-interactive.yaml; its direct model connection is not captured"}},
		{Name: "codex", Summary: "Codex exec, with CODEX_API_KEY (ChatGPT sign-in uses examples/agents/codex-chatgpt.yaml)", Command: "codex",
			Argv:     []string{"codex", "--no-daemon", "--sandbox", "danger-full-access", "--ask-for-approval", "never", "exec"},
			Contract: "\nharness: codex\ncapture: forwarder\nrecord: full\nmodels:\n  - {provider: openai, host: api.openai.com, port: 443}\n",
			// Without --no-daemon Codex starts a server of its own in the background, which the rules refuse, and ends.
			InteractiveArgv: []string{"codex", "--no-daemon", "--sandbox", "danger-full-access"}, InteractiveContract: "\nharness: codex\ncapture: off\nrecord: full\n",
			InteractiveHost: "tcp://api.openai.com:443",
			Notes:           []string{"  codex needs CODEX_API_KEY; export it before tego run agent.yaml", "  codex starts with a read-only task by default; use --prompt <text> to choose another task"}},
		// Pi reads no base-URL variable: harness: pi gives it a per-run extension that points its Anthropic provider
		// at the forwarder (ADR 0181), so the model is routed and counted like the other two.
		{Name: "pi", Summary: "Pi print mode, with an Anthropic API key or a Claude subscription token", Command: "pi",
			Argv:            []string{"pi", "-p"},
			Contract:        "\nharness: pi\ncapture: forwarder\nrecord: full\nmodels:\n  - {provider: anthropic, host: api.anthropic.com, port: 443}\n",
			InteractiveArgv: []string{"pi"}, InteractiveContract: "\nharness: pi\ncapture: off\nrecord: full\n",
			InteractiveHost: "tcp://api.anthropic.com:443",
			Notes:           []string{"  pi starts one task in print mode; use --prompt <text> to choose the task", "  pi uses ANTHROPIC_API_KEY or ANTHROPIC_OAUTH_TOKEN (the token claude setup-token prints; Pi's own pages say its use may be billed as extra usage, not from your plan); export one before tego run agent.yaml", "  for an OpenAI key, change the models: entry to {provider: openai, host: api.openai.com, port: 443} and pass OPENAI_API_KEY (docs/user/pi.md)", "  Pi has no permission prompts of its own: nothing but these rules decides what it may write, reach and start (docs/user/pi.md says what they do not decide)"}},
	}
}

func harnessFor(name string) (*Harness, error) {
	if name == "" {
		return nil, nil
	}
	if name == "claude" {
		name = "claude-code"
	}
	for _, h := range Harnesses() {
		if h.Name == name {
			return &h, nil
		}
	}
	return nil, usagef("unknown agent %q; use tego rules create --list to see claude-code, codex and pi", name)
}
