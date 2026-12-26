// SPDX-License-Identifier: AGPL-3.0-only

package agents

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/attention-span-ai/tego/internal/cli"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

const crewaiVerdicts = `version: 0
tests:
  - name: the agent writes its work
    action: fs.write
    path: out/report.txt
    expect: allow
  - name: CrewAI writes its temporary files
    action: fs.write
    path: out/tmp/x
    expect: allow
  - name: the agent writes next to the project's files
    action: fs.write
    path: agent.py
    expect: refused
  - name: a tool starts curl, which no entry lists
    action: exec
    path: /usr/bin/curl
    expect: refused
  - name: a tool fetches from a host nothing names
    action: net.connect
    host_port: example.org:443
    expect: refused
  - name: the model's host is reached only through the forwarder
    action: net.connect
    host_port: api.openai.com:443
    expect: refused
`

// TestCrewAIExample pins what a first CrewAI run needs (public issue 152): the two folders it keeps in the home folder
// and a temporary folder are writable, its telemetry is off, the project's own files stay as they are, and nothing but
// the model is reached.
func TestCrewAIExample(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(pkgDir, "crewai.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"~/.local/share/crewai/"`, `"~/.config/crewai/"`, `TMPDIR: "/path/to/project/out/tmp"`,
		`CREWAI_DISABLE_TELEMETRY: "true"`, "PermissionError",
	} {
		if !bytes.Contains(src, []byte(want)) {
			t.Errorf("the example no longer says %q", want)
		}
	}
	m := bareMachine(t)
	for _, s := range freshSetup["crewai.yaml"] {
		s.do(t, m)
	}
	path := placeOn(t, m, "crewai.yaml")
	table := filepath.Join(filepath.Dir(path), "crewai-verdicts.yaml")
	if err := os.WriteFile(table, []byte(crewaiVerdicts), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := cli.Main([]string{"tego", "compile", path, "--offline", "--test", table}, &out, &errb); code != identity.ExitOK {
		t.Errorf("the example's verdicts differ (exit %d):\n%s%s", code, out.String(), errb.String())
	}
	t.Logf("%s", errb.String())
}
