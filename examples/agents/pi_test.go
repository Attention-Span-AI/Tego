// SPDX-License-Identifier: AGPL-3.0-only

package agents

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/cli"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestPiPageHoldsEveryInstructionFile: the fs.deny_write line docs/user/pi.md gives for a project with a CLAUDE.md alone,
// or with no instruction file, refuses a run each name Pi reads instructions from. Pi reads the first name that is there,
// so one left open is read in place of the person's own file.
func TestPiPageHoldsEveryInstructionFile(t *testing.T) {
	page, err := os.ReadFile(filepath.Join(pkgDir, "..", "..", "docs", "user", "pi.md"))
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile("`fs\\.(deny_write: \\[\"\\./AGENTS\\.md\"[^`]*\\])`").FindSubmatch(page)
	if line == nil {
		t.Fatal("the page gives no fs.deny_write line that starts with ./AGENTS.md")
	}
	_, first, ok := agentknow.HeldAt(".tego/pi/AGENTS.override.md")
	if !ok || len(first.Before) == 0 {
		t.Fatal("agentknow no longer lists the names Pi reads instructions from")
	}
	rows := "version: 0\ntests:\n"
	for _, name := range append([]string{first.Name}, first.Before...) {
		rows += "  - name: a tool writes " + name + "\n    action: fs.write\n    path: " + name + "\n    expect: refused\n"
	}
	for _, there := range []string{"CLAUDE.md", ""} {
		path := place(t, "pi.yaml", `- "/dev/pts/"`, "- \"/dev/pts/\"\n  "+string(line[1]))
		if there != "" {
			if err := os.WriteFile(there, []byte("mine\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		table := filepath.Join(filepath.Dir(path), "instructions.yaml")
		if err := os.WriteFile(table, []byte(rows), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		if code := cli.Main([]string{"tego", "compile", path, "--offline", "--test", table}, &out, &errb); code != identity.ExitOK {
			t.Errorf("with %q there, %s leaves a name open (exit %d):\n%s%s", there, line[1], code, out.String(), errb.String())
		}
	}
}

// piVerdicts is a `compile --test` table of the decisions the Pi contract is for. Pi has no permission prompts, so
// each row is something its tools would otherwise do at once: an edit in the project is allowed; the project's own
// .pi folder (the extensions, MCP servers and settings Pi loads at its next start) and git's hooks are refused inside
// the writable project; a write outside it, a program no entry lists and every direct connection are refused; and
// the model's host is reached only through the forwarder.
const piVerdicts = `version: 0
tests:
  - name: Pi edits a file of the project
    action: fs.write
    path: src/main.go
    expect: allow
  - name: Pi keeps its sessions in its own folder of the project
    action: fs.write
    path: .pi-state/sessions/a/1.jsonl
    expect: allow
  - name: a tool writes an extension Pi would load at its next start
    action: fs.write
    path: .pi/extensions/later.js
    expect: refused
  - name: a tool adds an MCP server to the project's Pi settings
    action: fs.write
    path: .pi/mcp.json
    expect: refused
  - name: a tool writes outside the project
    action: fs.write
    path: ../elsewhere/x.txt
    expect: refused
  - name: the shell tool starts bash
    action: exec
    argv: [bash, -c, "ls"]
    expect: allow
  - name: a tool starts curl, which no entry lists
    action: exec
    path: /usr/bin/curl
    expect: refused
  - name: the model's host is reached only through the forwarder
    action: net.connect
    host_port: api.anthropic.com:443
    expect: refused
  - name: Pi's own site is not reached (PI_OFFLINE turns its start-up calls off)
    action: net.connect
    host_port: pi.dev:443
    expect: refused
`

// TestPiExample pins what lets examples/agents/pi.yaml run Pi (the terminal agent `pi`) under a contract with its model calls
// recorded, and what the guest rows that ran it rely on (docs/user/pi.md):
//   - harness: pi and capture through the forwarder: Pi reads no base-URL variable, so the run's extension carries
//     the route, and a direct connect to the model host is refused in every tier (R38);
//   - Pi's own folder in the project and its start-up network calls off, so the run needs neither ~/.pi/agent nor
//     pi.dev;
//   - the sign-in passed by environment: the built-in rules refuse the run Pi's saved sign-ins;
//   - the project's .pi held although the whole project is writable (the built-in protected set);
//   - what compile prints of the provision: the file, pi given -e, the hook and the route.
func TestPiExample(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(pkgDir, "pi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`command: ["pi"]`, "harness: pi", "capture: forwarder", "{ provider: anthropic, host: api.anthropic.com, port: 443 }",
		`PI_CODING_AGENT_DIR: "${TEGO_PROJECT_DIR}/.pi-state"`, `PI_OFFLINE: "1"`,
	} {
		if !bytes.Contains(src, []byte(want)) {
			t.Errorf("pi.yaml no longer holds %s", want)
		}
	}
	c := compile(t, "pi.yaml")
	if c.Capture != "forwarder" {
		t.Errorf("capture %q, want forwarder", c.Capture)
	}
	if len(c.Net) != 0 {
		t.Errorf("net.allow %v names a host: the forwarder's listener is the one route", c.Net)
	}
	for _, name := range identity.ForwarderVarNames {
		if _, set := c.EnvSet[name]; set {
			t.Errorf("env.set gives %s, which the run's forwarder sets", name)
		}
	}
	if w := c.writes(); !slices.Contains(w, "/dev/null") {
		t.Errorf("fs.write %v lacks /dev/null, which Pi's shell tool redirects into", w)
	}
	requireDirectConnectRefused(t, "pi.yaml")

	path := place(t, "pi.yaml")
	if err := os.MkdirAll("src", 0o755); err != nil {
		t.Fatal(err)
	}
	table := filepath.Join(filepath.Dir(path), "pi-verdicts.yaml")
	if err := os.WriteFile(table, []byte(piVerdicts), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := cli.Main([]string{"tego", "compile", path, "--offline", "--test", table}, &out, &errb); code != identity.ExitOK {
		t.Errorf("the example's rule table is not what its comments say (exit %d):\n%s%s", code, out.String(), errb.String())
	}
	// A mutant with the built-in set's own entry reopened shows the .pi rows can fail: a declared write entry at a
	// target's own path drops it from the set (SEMANTICS §2).
	mutant := place(t, "pi.yaml", `- "/dev/tty"`, "- \"/dev/tty\"\n    - \"./.pi/\"")
	if err := os.MkdirAll(".pi", 0o755); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if code := cli.Main([]string{"tego", "compile", mutant, "--offline", "--test", table}, &out, &errb); code == identity.ExitOK ||
		!strings.Contains(out.String()+errb.String(), "a tool writes an extension Pi would load at its next start") {
		t.Errorf("with ./.pi/ granted the extension row still passed (exit %d):\n%s%s", code, out.String(), errb.String())
	}

	out.Reset()
	errb.Reset()
	if code := cli.Main([]string{"tego", "compile", place(t, "pi.yaml"), "--offline"}, &out, &errb); code != identity.ExitOK {
		t.Fatalf("tego compile pi.yaml: exit %d:\n%s", code, errb.String())
	}
	for _, want := range []string{
		"harness   pi provisions: tego-pi.js", "Pi's anthropic model calls go through the run's forwarder",
		`"-e" "$XDG_RUNTIME_DIR/tego/<run id>/tego-pi.js"`, "harness   env TEGO_PI_EXTENSION", `"hook" "pi"`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("compile does not print %q:\n%s", want, out.String())
		}
	}
}
