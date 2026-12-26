// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// rowsOf compiles the sections in rules, for a project in the home, and returns the screen's rows as printed.
func rowsOf(t *testing.T, w *agentWorld, rules string) string {
	t.Helper()
	var errs bytes.Buffer
	env, _ := initCheckEnv(&errs)
	home, err := filepath.EvalSymlinks(w.Home)
	if err != nil {
		t.Fatal(err)
	}
	project, err := filepath.EvalSymlinks(w.Project)
	if err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(home, ".local/share/tego/codex-chatgpt")
	rt, ds := setup.Preview([]byte("version: 0\nname: shop\ncommand: [\"/bin/sh\"]\n"+rules), filepath.Join(home, "shop.yaml"), project,
		[]string{kept}, env)
	if rt == nil {
		var out strings.Builder
		_ = agent.WriteDiagnostics(&out, ds)
		t.Fatalf("the rules do not compile: %s\n%s", out.String(), errs.String())
	}
	var lines []string
	for _, r := range rulesRows(rt, rulesPlace{project: project, home: home, kept: kept, agent: "Codex"}) {
		lines = append(lines, r.lines()...)
	}
	return strings.Join(lines, "\n") + "\n"
}

// TestTheScreensRowsSayWhatTheRulesAllow: whatever rules are given, a row never says less than they allow.
func TestTheScreensRowsSayWhatTheRulesAllow(t *testing.T) {
	w := newAgentWorld(t)
	outside := t.TempDir()
	if real, err := filepath.EvalSymlinks(outside); err == nil {
		outside = real
	}
	if err := os.Symlink(outside, filepath.Join(w.Project, "elsewhere")); err != nil {
		t.Fatal(err)
	}
	w.folder(t, "notes")
	project := tildeHome(w.Project, w.Home)
	const never = "Never reads           your saved logins and keys, and this project's .env files"
	const noNet = "net: {allow: []}\n"
	for _, tt := range []struct {
		name, rules string
		want        []string
	}{
		{"no section at all", "", []string{"Changes files in      no folder\n", never + "\n", "Reaches               nothing\n"}},
		{"the project and what is in it", "fs: {write: [\"./\", \"./elsewhere/\", \"" + outside + "/\", \"/dev/null\"]}\n" + noNet,
			[]string{"Changes files in      " + project + ",\n                      " + outside + "\n"}},
		{"a link out of the project", "fs: {write: [\"./elsewhere/\"]}\n" + noNet, []string{"Changes files in      " + outside + "\n"}},
		{"another folder", "fs: {write: [\"./\", \"~/notes/\"]}\n" + noNet, []string{project + ", ~/notes\n"}},
		{"the agent's own folder", "fs: {write: [\"./\", \"~/.local/share/tego/codex-chatgpt/\"]}\n" + noNet, []string{project + ", Codex's own folder\n"}},
		{"secrets are not closed", "fs: {write: [\"./\"], deny_read: []}\n" + noNet, []string{"Can also read         your saved logins and keys, and this project's .env files\n"}},
		{"an entry of one's own keeps the list", "fs: {deny_read: [\"~/notes/\"]}\n" + noNet, []string{never + "\n"}},
		{"reads that are not held", "fs: {write: [\"./\"], reads: direct}\n" + noNet, []string{never + "\n                      outside the folders above\n"}},
		{"any address", "net: {mode: open}\n", []string{"Reaches               any address on the internet and on your network\n"}},
		{"known names", "net: {allow: [\"api.anthropic.com:443\", \"registry.npmjs.org:443\", \"pypi.org:443\", \"files.pythonhosted.org:443\"]}\n",
			[]string{"Reaches               Claude's API, the npm registry, PyPI\n"}},
		{"a known host at another port, and others", "net: {allow: [\"api.anthropic.com:8443\", \"example.com:443\", \"127.0.0.1:5432\", \"10.0.0.0/8:22\"]}\n",
			[]string{"api.anthropic.com:8443, example.com, 127.0.0.1:5432", "10.0.0.0/8"}},
		{"servers of its own", "net: {allow: [\"api.anthropic.com:443\"], own_servers: true}\n",
			[]string{"Reaches               Claude's API, servers it starts on this computer\n"}},
		{"nothing but servers of its own", "net: {own_servers: true}\n", []string{"Reaches               servers it starts on this computer\n"}},
		{"asks", "fs: {ask: [\"~/notes/\"]}\nnet: {allow: [], ask: [\"example.com:443\"]}\n", []string{"Asks you first        before some files or addresses\n"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := rowsOf(t, w, tt.rules)
			for _, want := range tt.want {
				if !strings.Contains(got, want) {
					t.Errorf("the rows lack %q:\n%s", want, got)
				}
			}
			if tt.name != "asks" && strings.Contains(got, "Asks you first") {
				t.Errorf("nothing is asked:\n%s", got)
			}
		})
	}
}

// TestTheScreenSaysWhatItCouldNotLookThrough: a project with more in it than the search for .env files reads has one line
// that says so, and an ordinary project has none.
func TestTheScreenSaysWhatItCouldNotLookThrough(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	const line = "Tego could not look through all of this project, so the agent may be able to read a .env file in it."
	_, out, _ := w.first(t, "claude", "")
	if strings.Contains(out, "look through") {
		t.Errorf("an ordinary project has the line:\n%s", out)
	}
	big := w.folder(t, "bot/data")
	one := filepath.Join(big, "one")
	if err := os.WriteFile(one, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 50_000 { // envScanMaxEntries of pkg/spec/agent, with the names above
		if err := os.Link(one, filepath.Join(big, strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	_, out, _ = w.first(t, "claude", "")
	inOrder(t, strings.Join(strings.Fields(out), " "), "Reaches", line, startKeys)
}

// TestALongRowGoesOnUnderItself: a row fits a window of 80 columns, names every value up to a dozen and counts the rest,
// and prints no control character of a folder's name.
func TestALongRowGoesOnUnderItself(t *testing.T) {
	r := screenRow{name: "Reaches"}
	for range 15 {
		r.values = append(r.values, "host.example.com")
	}
	r.values[0] = "bad\x1b[2Jname"
	lines := r.lines()
	if len(lines) < 4 || !strings.HasPrefix(lines[1], strings.Repeat(" ", rowName)+"host") || !strings.HasSuffix(lines[len(lines)-1], "and 3 more") {
		t.Errorf("rows:\n%s", strings.Join(lines, "\n"))
	}
	for _, l := range lines {
		if len(l) > rowName+rowWidth+1 || strings.Contains(l, "\x1b") {
			t.Errorf("line %q", l)
		}
	}
}
