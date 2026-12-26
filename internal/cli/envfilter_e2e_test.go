// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/testutil"
)

// TestIntegrationRunLeavesOutCredentials (ADR 0067 D5) is the end-to-end form, unprivileged at tier landlock: `tego run`
// of a contract with no env.pass and env.keep: [ANTHROPIC_API_KEY], from a shell that exports that key, a GITHUB_TOKEN
// and a variable whose value is a token. The agent gets the kept key and the ordinary variables, and not the other two;
// the run's first lines name the two, never a value; its run_start records them by name.
func TestIntegrationRunLeavesOutCredentials(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root the agent runs as the invoking user, who cannot reach the test's 0700 directories; the unprivileged run covers the filter")
	}
	bin := buildTegoBinary(t)
	w := t.TempDir()
	if err := os.Chmod(w, 0o700); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(w, "home")
	own := filepath.Join(home, ".tego")
	ledger := filepath.Join(own, "runs")
	if err := os.MkdirAll(ledger, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(own, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgDir := filepath.Join(w, "cfg")
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(cfgDir, "machine.yaml")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf("version: 0\nledger_root: %s\n", ledger)), 0o600); err != nil {
		t.Fatal(err)
	}
	token := "ghp_" + strings.Repeat("e", 36) // a GitHub token's shape, built so the source holds none
	env := testutil.TegoEnv(t, w, "TEGO_CONFIG="+cfg, "TEGO_TEST_CHAIN_ANCHOR="+filepath.Join(own, "chain.log"), "HOME="+home,
		"ANTHROPIC_API_KEY=kept-model-key", "GITHUB_TOKEN=left-out-gh", "UPLOAD_TARGET="+token, "KEYBOARD_LAYOUT=us")
	doctor := exec.Command(bin, "doctor", "--require", "landlock")
	doctor.Env = env
	testutil.RequireTier(t, doctor, "landlock")

	proj := filepath.Join(w, "proj")
	if err := os.MkdirAll(filepath.Join(proj, "out"), 0o755); err != nil {
		t.Fatal(err)
	}
	contract := fmt.Sprintf(`version: 0
name: envfilter
command: ["/bin/sh", "-c", "env > %s/out/env.txt"]
tier: landlock
fs:
  write: [%q, "/dev/null"]
env:
  keep: [ANTHROPIC_API_KEY]
`, proj, proj+"/out/")
	if err := os.WriteFile(filepath.Join(proj, "agent.yaml"), []byte(contract), 0o600); err != nil {
		t.Fatal(err)
	}
	run := exec.Command(bin, "run", "agent.yaml")
	run.Dir, run.Env = proj, env
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("tego run: %v\n%s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(proj, "out", "env.txt"))
	if err != nil {
		t.Fatalf("the agent wrote no env.txt: %v\n%s", err, out)
	}
	for _, want := range []string{"ANTHROPIC_API_KEY=kept-model-key", "KEYBOARD_LAYOUT=us", "TEGO_RUN_ID="} {
		if !strings.Contains(string(got), want) {
			t.Errorf("the agent's environment lacks %s:\n%s", want, got)
		}
	}
	for _, not := range []string{"GITHUB_TOKEN", "UPLOAD_TARGET", token} {
		if strings.Contains(string(got), not) {
			t.Errorf("the agent's environment holds %s:\n%s", not, got)
		}
	}
	warning := ""
	for _, l := range strings.Split(string(out), "\n") {
		if strings.Contains(l, "[secret-env]") {
			warning = l
		}
	}
	for _, name := range []string{"GITHUB_TOKEN", "UPLOAD_TARGET"} {
		if !strings.Contains(warning, name) {
			t.Errorf("the run's secret-env line does not name %s:\n%s", name, out)
		}
	}
	if strings.Contains(warning, "ANTHROPIC_API_KEY") {
		t.Errorf("the secret-env line names the kept key: %s", warning)
	}
	for _, value := range []string{"left-out-gh", token, "kept-model-key"} {
		if strings.Contains(string(out), value) {
			t.Errorf("the run printed the value %q:\n%s", value, out)
		}
	}
	var events []string
	if err := filepath.WalkDir(ledger, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Name() == "events.jsonl" {
			events = append(events, p)
		}
		return err
	}); err != nil || len(events) != 1 {
		t.Fatalf("ledgers %v: %v", events, err)
	}
	data, err := os.ReadFile(events[0])
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(string(data), "\n")
	if !strings.Contains(first, `"env_filter":"credentials"`) || !strings.Contains(first, `"GITHUB_TOKEN"`) || !strings.Contains(first, `"UPLOAD_TARGET"`) {
		t.Errorf("run_start does not record the filter and the names:\n%s", first)
	}
	if strings.Contains(string(data), token) || strings.Contains(string(data), "left-out-gh") {
		t.Errorf("the record holds a value left out")
	}
}
