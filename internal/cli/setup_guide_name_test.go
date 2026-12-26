// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestASecondAgentInAProjectHasItsOwnName: with Claude Code set up on the test project, setting up another program
// there asks to replace nothing: it gets a name of its own, and what the guide says to start is that program. The guide
// asked "Overwrite it?" with No marked, kept Claude Code's rules on No, and then offered to start the other program,
// which started Claude Code.
func TestASecondAgentInAProjectHasItsOwnName(t *testing.T) {
	f := onFixture(t, "fresh")
	noLogins(t)
	fakeProgram(t, "claude")
	fakeProgram(t, "mybot")
	t.Chdir(f.Home)
	if code, out, errs := runGuide(t, "2\n1\n\n2\nsk-test-123\n"); code != identity.ExitOK {
		t.Fatalf("Claude Code: exit %d\n%s\n%s", code, out, errs)
	}
	claude := savedRules(t, guideSample)

	// Claude Code is signed in now, so its screen comes first, and another agent is under c.
	const mybot = "1\nc\n4\n4\nmybot\n\n"
	code, out, errs := runGuide(t, mybot)
	if code != identity.ExitOK {
		t.Fatalf("the second agent: exit %d\n%s\n%s", code, out, errs)
	}
	wantAll(t, "the second agent", out, "tego-sample is there already and stays as it is: it runs Claude Code. These rules are named tego-sample-mybot.",
		"✓ Saved these rules as tego-sample-mybot", "&& tego run tego-sample-mybot")
	if strings.Contains(out, "Overwrite it?") {
		t.Errorf("it asked to replace something:\n%s", out)
	}
	if got := savedRules(t, guideSample); got != claude {
		t.Errorf("Claude Code's rules changed:\n%s", got)
	}
	if got := savedRules(t, "tego-sample-mybot"); !strings.Contains(got, `command: ["mybot"]`) {
		t.Errorf("the second agent's rules start something else:\n%s", got)
	}

	// The same agent set up again is that agent: the question is about its own rules.
	editSavedRules(t, "tego-sample-mybot")
	code, out, errs = runGuide(t, mybot+"1\n\n")
	if code != identity.ExitOK {
		t.Fatalf("again: exit %d\n%s\n%s", code, out, errs)
	}
	wantAll(t, "again", out, "tego-sample-mybot.yaml already exists", "Overwrite it?", "✓ Kept agent tego-sample-mybot")
}

// TestNameBeside: the name an agent gets when others are there.
func TestNameBeside(t *testing.T) {
	w := newRegistryWorld(t)
	base := filepath.Dir(w.project)
	folder := func(rel string) string {
		p := filepath.Join(base, rel)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := os.MkdirAll(filepath.Join(w.user, registry.AgentsDir), 0o700); err != nil {
		t.Fatal(err)
	}
	has := func(name, command, dir string) {
		text := "version: 0\nname: " + name + "\ncommand: " + command + "\n"
		if command == "" {
			text = "not rules: ["
		}
		if err := os.WriteFile(filepath.Join(w.user, registry.AgentsDir, name+".yaml"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if dir != "" {
			if err := registry.WriteProject(w.user, name, dir); err != nil {
				t.Fatal(err)
			}
		}
	}
	work, play := folder("work/app"), folder("play/app")
	long := strings.Repeat("a", 38)
	has("app", `["claude"]`, work)
	has("app-codex", `["codex"]`, work)
	has("line", `["/bin/sh", "-c", "bot --x | tee out"]`, work)
	has("broken", "", work)
	has("unlinked", `["claude"]`, "")
	has(long, `["claude"]`, work)
	has("play-app", `["claude"]`, play)
	has("both", `["claude"]`, work)
	has("both-codex", `["pi"]`, work)
	gone := folder("gone/app")
	has("gone", `["claude"]`, gone)
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}

	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ what, name, program, dir, want, said string }{
		{"nobody has the name", "new", "claude", work, "new", ""},
		{"the same agent again", "app", "claude", work, "app", ""},
		{"another program in the project, set up before", "app", "codex", work, "app-codex", "app is there already and stays as it is: it runs Claude Code"},
		{"a third program there", "app", "my.bot", work, "app-my-bot", "app is there already and stays as it is: it runs Claude Code"},
		{"a folder of the same name, set up before", "app", "claude", play, "play-app", "app is there already and stays as it is: it works in " + work},
		{"another program in that folder", "app", "codex", play, "play-app-codex", "app is there already and stays as it is: it works in " + work},
		{"a line for a shell, the same program", "line", "bot", work, "line", ""},
		{"rules that cannot be read", "broken", "codex", work, "broken", ""},
		{"rules without a project, the same program", "unlinked", "claude", play, "unlinked", ""},
		{"rules without a project, another program", "unlinked", "codex", play, "unlinked-codex", "unlinked is there already and stays as it is: it runs Claude Code"},
		{"a project that is gone", "gone", "claude", play, "gone", ""},
		{"both names taken", "both", "codex", work, "both-3", "both is there already and stays as it is: it runs Claude Code"},
		{"a name at the limit", long, "codex", work, long[:34] + "-codex", long + " is there already and stays as it is: it runs Claude Code"},
	} {
		got, said := nameBeside(m, c.name, c.program, c.dir)
		if got != c.want || !registry.IsName(got) {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
		if c.said == "" && said != "" || !strings.Contains(said, c.said) {
			t.Errorf("%s: it says %q, want %q", c.what, said, c.said)
		}
	}
}

// TestAJoinedNameIsAName: two names of any length joined are a name an agent may have, that begins with the first and
// holds something of the second. Two long ones gave a name that was too long, which the guide then could not save.
func TestAJoinedNameIsAName(t *testing.T) {
	word := strings.Repeat("abcdefgh-", 5)[:maxAgentName]
	for i := 1; i <= maxAgentName; i++ {
		for j := 1; j <= maxAgentName; j++ {
			a, b := strings.TrimRight(word[:i], "-"), strings.TrimRight(word[:j], "-")
			got := joinName(a, b)
			first, second, _ := strings.Cut(got, "-")
			if _, err := identity.ParseAgentID(got); err != nil || first == "" || second == "" || a[0] != got[0] {
				t.Fatalf("joinName(%q, %q) = %q: %v", a, b, got, err)
			}
			if len(a)+1+len(b) <= maxAgentName && got != a+"-"+b {
				t.Fatalf("joinName(%q, %q) = %q, though both fit", a, b, got)
			}
		}
	}
}
