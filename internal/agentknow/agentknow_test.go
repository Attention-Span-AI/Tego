// SPDX-License-Identifier: AGPL-3.0-only

package agentknow

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/harness"
)

// TestEveryProvisionedHarnessHasARow: a harness the launcher provisions is an agent the dashboard and the setup must
// know, so adding one to harness.Names without a row here fails.
func TestEveryProvisionedHarnessHasARow(t *testing.T) {
	for _, n := range harness.Names() {
		if n == harness.Auto || n == harness.Generic || n == harness.None {
			continue
		}
		found := false
		for _, a := range Agents {
			found = found || a.Harness == string(n)
		}
		if !found {
			t.Errorf("harness %q has no row in agentknow.Agents", n)
		}
	}
	for _, a := range Agents {
		if a.Harness != "" && harness.Detect(a.Name) != harness.Name(a.Harness) {
			t.Errorf("%s: harness %q is not what a command named %s detects as", a.Name, a.Harness, a.Name)
		}
	}
}

// TestRowsAreWellFormed: names are unique, and every path is whole segments so a lookup never matches a part of one.
func TestRowsAreWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, a := range Agents {
		if a.Name == "" || a.Display == "" || seen[a.Name] {
			t.Errorf("agent %+v: name and display are required and the name is unique", a)
		}
		seen[a.Name] = true
		for _, s := range a.RunsLater {
			if !strings.HasPrefix(s, "/") || !strings.HasSuffix(s, "/") {
				t.Errorf("%s: RunsLater %q must be a slash-wrapped path", a.Name, s)
			}
		}
		for _, f := range a.Folders {
			if !strings.HasPrefix(f.Dir, "/") {
				t.Errorf("%s: folder %q must start with a slash", a.Name, f.Dir)
			}
		}
	}
}

// TestNoFourthCopy: the paths the table holds are written nowhere else in the dashboard or the setup, so a new agent
// stays a change to this table alone. Read from the table, so it follows the table's rows.
func TestNoFourthCopy(t *testing.T) {
	var paths []string
	for _, a := range Agents {
		for _, f := range a.Folders {
			paths = append(paths, strings.Trim(f.Dir, "/"))
		}
		for _, l := range a.Logins {
			paths = append(paths, strings.Trim(l, "/"))
		}
		for _, r := range a.RunsLater {
			paths = append(paths, strings.Trim(r, "/"))
		}
	}
	for _, root := range []string{"../control", "../setup"} {
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, path := range paths {
				if strings.Contains(string(src), `"`+path) || strings.Contains(string(src), `/`+path+`"`) ||
					strings.Contains(string(src), `"/`+path) {
					t.Errorf("%s writes %q, which agentknow's table holds: read it from there", p, path)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// TestSignInsNameEachVariableOnce: SignIns lists every variable of an agent's two lists, each once, since the lists may
// share names (Pi's do) and env.keep is written from it. Pi reads an OpenAI key too, so the name is among its own
// though the rules setup writes for Pi by name route Anthropic's model alone.
func TestSignInsNameEachVariableOnce(t *testing.T) {
	for _, a := range Agents {
		count := map[string]int{}
		for _, e := range SignIns(a.Name) {
			count[e.Value]++
		}
		for name, n := range count {
			if n != 1 {
				t.Errorf("%s: SignIns names %s %d times", a.Name, name, n)
			}
		}
		if a.Needs == nil {
			continue
		}
		for _, list := range [][]Entry{a.Needs.Pass, a.Needs.SetupPass} {
			for _, e := range list {
				if count[e.Value] == 0 {
					t.Errorf("%s: SignIns leaves out %s", a.Name, e.Value)
				}
			}
		}
	}
	var pi []string
	for _, e := range SignIns("pi") {
		pi = append(pi, e.Value)
	}
	if want := []string{"ANTHROPIC_API_KEY", "ANTHROPIC_OAUTH_TOKEN", "OPENAI_API_KEY"}; !slices.Equal(pi, want) {
		t.Errorf("SignIns(pi) = %v, want %v", pi, want)
	}
}

func TestLookups(t *testing.T) {
	settings := ""
	for _, h := range ByProgram("pi").Needs.Held {
		if strings.HasSuffix(h.Name, ".json") && !json.Valid([]byte(h.Text)) {
			t.Errorf("%s is made with %q, which Pi cannot read", h.Name, h.Text)
		}
		if h.Name == "settings.json" {
			settings = h.Text
		}
	}
	// With no such version Pi's interface tries to write its own at every start, which these rules refuse.
	if !strings.Contains(settings, `"lastChangelogVersion": "999.0.0"`) {
		t.Errorf("settings.json is made with %q", settings)
	}
	if a, state := FolderOf("/home/u/.cache/codex/x"); a != "codex" || !state {
		t.Errorf("FolderOf codex cache = %q, %v", a, state)
	}
	if a, _ := FolderOf("/w/with/claude-home/x"); a != "" {
		t.Errorf("a folder only named like an agent's belongs to %q", a)
	}
	if !RunsLater("/w/.cursor/hooks/x/") || RunsLater("/w/.claude/projects/x/") {
		t.Error("RunsLater: a hook runs later, a session log does not")
	}
	if got := LoginKind("/home/u/.codex/auth.json"); got != "Codex's login" {
		t.Errorf("LoginKind = %q", got)
	}
	if InCommand("/usr/bin/claude") != "claude" || InCommand("python") != "" {
		t.Error("InCommand")
	}
	// A two-letter name is matched whole, or by its node package: pip, copilot and an api server are not Pi.
	for word, want := range map[string]string{
		"pi": "pi", "/home/u/.local/bin/pi": "pi", "/usr/lib/node_modules/@earendil-works/pi-coding-agent/dist/bundle/cli.js": "pi",
		"/nix/store/x-pi-coding-agent-1.6.0/lib/node_modules/pi-monorepo/dist/bundle/cli.js": "pi",
		"pip": "", "/usr/bin/pip3": "", "copilot": "", "/opt/api/server": "", "/srv/pi/run.sh": "", "spin": "",
	} {
		if got := InCommand(word); got != want {
			t.Errorf("InCommand(%q) = %q, want %q", word, got, want)
		}
	}
	if a, state := FolderOf("/home/u/.pi/agent/sessions/x/1.jsonl"); a != "pi" || !state {
		t.Errorf("FolderOf Pi's sessions = %q, %v", a, state)
	}
	if a, state := FolderOf("/w/proj/.pi/extensions/later.ts"); a != "pi" || state {
		t.Errorf("FolderOf a project's Pi extensions = %q, %v", a, state)
	}
	// The folder Tego gives an agent in the project is its own too; Tego's other folders are no agent's.
	for p, want := range map[string]string{
		"/w/proj/.tego/pi/auth.json": "pi", "/w/proj/.tego/pi": "pi", "/w/proj/.tego/claude/.credentials.json": "claude",
		"/w/proj/.tego/codex/auth.json": "codex", "/w/proj/.tego/tmp/auth.json": "", "/w/proj/.tego/pip/x": "", "/home/u/.tego/runs/x": "",
	} {
		if a, state := FolderOf(p); a != want || state {
			t.Errorf("FolderOf(%s) = %q, %v, want %q and no state folder", p, a, state, want)
		}
	}
	// What runs later and what is a sign-in there is told as in the home's folder it replaces.
	for p, want := range map[string]bool{
		"/w/proj/.tego/pi/extensions/x.ts/": true, "/w/proj/.tego/pi/models.json/": true, "/.tego/pi/bin/rg/": true,
		"/w/proj/.tego/claude/settings.json/": true, "/w/proj/.tego/claude/.claude.json/": true, "/w/proj/.tego/codex/config.toml/": true,
		"/w/proj/.tego/pi/sessions/x/1.jsonl/": false, "/w/proj/.tego/codex/log/x/": false, "/w/proj/.tego/pip/extensions/x.ts/": false,
		"/w/proj/pi/extensions/x.ts/": false,
	} {
		if RunsLater(p) != want {
			t.Errorf("RunsLater(%s) = %v, want %v", p, !want, want)
		}
	}
	for p, want := range map[string]string{
		"/w/proj/.tego/pi/auth.json": "Pi's login", "/w/proj/.tego/pi/mcp-auth.json": "Pi's login",
		"/w/proj/.tego/claude/.credentials.json": "Claude Code's login", "/w/proj/.tego/codex/auth.json": "Codex's login",
		"/w/proj/.tego/tmp/auth.json": "", "/w/proj/.tego/pi/x/auth.json": "",
	} {
		if got := LoginKind(p); got != want {
			t.Errorf("LoginKind(%s) = %q, want %q", p, got, want)
		}
	}
	if !RunsLater("/home/u/.pi/agent/extensions/x.ts/") || RunsLater("/home/u/.pi/agent/sessions/x/1.jsonl/") {
		t.Error("RunsLater: Pi loads an extension later, a session file runs nothing")
	}
	if got := LoginKind("/home/u/.pi/agent/auth.json"); got != "Pi's login" {
		t.Errorf("LoginKind = %q", got)
	}
}
