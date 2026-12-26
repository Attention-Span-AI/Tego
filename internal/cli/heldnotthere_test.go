// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// compile says once per write entry which places beneath it the built-in deny_write set holds while they are not there
// (ADR 0177) and how a person lifts one (name the place itself in fs.write); under fs.assurance: kernel compile's own
// finding names them, and the note is left out. A place that is there, and a place a link holds, are not in the note.
func TestCompileNotesThePlacesHeldWhileNotThere(t *testing.T) {
	missing := func(p string) agent.FSRule {
		return agent.FSRule{Kind: agent.FSDenyWrite, BuiltIn: true, Unenforced: true, Missing: true, Path: p, Resolved: p,
			Names: []agent.HeldName{{Path: p, Missing: true}}}
	}
	rt := &agent.RuleTable{FS: []agent.FSRule{{Kind: agent.FSWrite, Path: "/p", Raw: "./", Resolved: "/p"},
		{Kind: agent.FSWrite, Path: "/h/.config", Raw: "~/.config", Resolved: "/h/.config"}},
		DenyWrite: []agent.FSRule{missing("/p/.claude"), missing("/p/.mcp.json"), missing("/h/.config/environment.d"),
			{Kind: agent.FSDenyWrite, BuiltIn: true, Unenforced: true, Missing: true, Path: "/h/.config/fish/config.fish",
				Resolved: "/h/.config/fish/config.fish", Names: []agent.HeldName{{Path: "/h/.config/fish", Missing: true}}},
			{Kind: agent.FSDenyWrite, BuiltIn: true, Unenforced: true, Path: "/p/.git/hooks", Resolved: "/p/.git/hooks"},
			{Kind: agent.FSDenyWrite, BuiltIn: true, Unenforced: true, Path: "/h/.config/systemd/user", Resolved: "/h/dots/systemd/user",
				Names: []agent.HeldName{{Path: "/h/.config/systemd"}}}}}
	var stderr bytes.Buffer
	noteHeldNotThere(&stderr, rt)
	lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want one note per write entry, got:\n%s", stderr.String())
	}
	for i, want := range []string{`fs.write "./": the built-in deny_write set holds /p/.claude, /p/.mcp.json, not made yet`,
		`fs.write "~/.config": the built-in deny_write set holds /h/.config/environment.d, /h/.config/fish/config.fish ` +
			`(held at /h/.config/fish with all that lies beneath it), not made yet`} {
		if !strings.Contains(lines[i], want) || !strings.Contains(lines[i], "name that place itself in fs.write") ||
			!strings.Contains(lines[i], "best effort at tier landlock") || !strings.Contains(lines[i], "["+codeHeldNotThere+"]") {
			t.Errorf("note %d: %s\nwant %q, the best-effort words, the lift and the code", i, lines[i], want)
		}
	}
	if strings.Contains(stderr.String(), "hooks") || strings.Contains(stderr.String(), "systemd") {
		t.Errorf("the note names a place that is there:\n%s", stderr.String())
	}
	rt.FSAssurance = agent.FSAssuranceKernel
	stderr.Reset()
	noteHeldNotThere(&stderr, rt)
	if stderr.Len() != 0 {
		t.Errorf("under fs.assurance: kernel: %s", stderr.String())
	}
}

// A contract's own fs.deny_write entry that is not there is noted at tier bpflsm, where no warning names it, so a name
// typed wrong is seen; at the other tiers compile's best-effort warning says it.
func TestCompileNotesTheContractsOwnEntryNotThere(t *testing.T) {
	rt := &agent.RuleTable{Tier: backend.TierBPFLSM, FSAssurance: agent.FSAssuranceKernel, DenyWrite: []agent.FSRule{
		{Kind: agent.FSDenyWrite, Raw: "./new.yml", Missing: true, Path: "/p/new.yml", Resolved: "/p/new.yml",
			Names: []agent.HeldName{{Path: "/p/new.yml", Missing: true}}},
		{Kind: agent.FSDenyWrite, Raw: "./ci/deploy.yml", Missing: true, Path: "/p/ci/deploy.yml", Resolved: "/p/ci/deploy.yml",
			Names: []agent.HeldName{{Path: "/p/ci", Missing: true}}},
		{Kind: agent.FSDenyWrite, Raw: "./there", Path: "/p/there", Resolved: "/p/there"}}}
	var stderr bytes.Buffer
	noteHeldNotThere(&stderr, rt)
	lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"./new.yml": /p/new.yml is not there yet, and a run may not make it`) ||
		!strings.Contains(lines[1], `"./ci/deploy.yml": /p/ci/deploy.yml is not there yet, and a run may not make /p/ci or anything beneath it`) {
		t.Errorf("want one note per entry not there, got:\n%s", stderr.String())
	}
	rt.Tier = backend.TierLandlock
	stderr.Reset()
	if noteHeldNotThere(&stderr, rt); stderr.Len() != 0 {
		t.Errorf("at tier landlock compile's own warning names the entry: %s", stderr.String())
	}
}
