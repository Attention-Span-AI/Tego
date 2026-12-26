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

// TestIntegrationRunSaysWhichEnvFileItRefuses is the end-to-end form, unprivileged at tier landlock. A program that
// reads the project's .env stops on "permission denied"; the closing lines name the file and the ways on. A program
// that ends well gets no line. The way the line gives, the file named under fs.write, does let the program read it.
func TestIntegrationRunSaysWhichEnvFileItRefuses(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root the agent runs as the invoking user, who cannot reach the test's 0700 directories; the unprivileged run covers the closing lines")
	}
	bin := buildTegoBinary(t)
	w, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(w, 0o700); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(w, "home")
	own := filepath.Join(home, ".tego")
	ledger := filepath.Join(own, "runs")
	cfgDir := filepath.Join(w, "cfg")
	proj := filepath.Join(w, "proj")
	for _, d := range []string{ledger, cfgDir, filepath.Join(proj, "out")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := filepath.Join(cfgDir, "machine.yaml")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf("version: 0\nledger_root: %s\n", ledger)), 0o600); err != nil {
		t.Fatal(err)
	}
	env := testutil.TegoEnv(t, w, "TEGO_CONFIG="+cfg, "TEGO_TEST_CHAIN_ANCHOR="+filepath.Join(own, "chain.log"), "HOME="+home)
	doctor := exec.Command(bin, "doctor", "--require", "landlock")
	doctor.Env = env
	testutil.RequireTier(t, doctor, "landlock")

	secret := filepath.Join(proj, ".env")
	if err := os.WriteFile(secret, []byte("FAKE_SECRET=read-me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(name, script, write string) (string, error) {
		t.Helper()
		contract := fmt.Sprintf("version: 0\nname: envfile\ncommand: [\"/bin/sh\", \"-c\", %q]\ntier: landlock\nfs:\n  write: [%s]\n",
			script, write)
		if err := os.WriteFile(filepath.Join(proj, name), []byte(contract), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "run", name)
		cmd.Dir, cmd.Env = proj, env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	outOnly := `"./out/", "/dev/null"`

	out, err := run("refused.yaml", "cat ./.env", outOnly)
	if err == nil {
		t.Fatalf("the agent read the .env file:\n%s", out)
	}
	for _, want := range []string{"  .env: ", secret, "from the start", "env.pass", `fs.write: ["` + secret + `"]`} {
		if !strings.Contains(out, want) {
			t.Errorf("the closing lines of a run that stopped on the file lack %q:\n%s", want, out)
		}
	}
	if out, err := run("well.yaml", "cat ./.env; exit 0", outOnly); err != nil || strings.Contains(out, "  .env: ") {
		t.Errorf("a run that ended well: %v\n%s", err, out)
	}
	// A template is read as any file is, in a folder the agent only reads and then in one it writes, where the run
	// holds its reads for the .env file in it. The .env file beside it stays refused both times.
	for _, dir := range []string{".", "./out"} {
		for name, body := range map[string]string{".env": "FAKE_SECRET=read-me\n", ".env.lambda.example": "NAME=template\n"} {
			if err := os.WriteFile(filepath.Join(proj, dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out, err = run("template.yaml", "cat "+dir+"/.env.lambda.example && ! cat "+dir+"/.env", outOnly)
		if err != nil || !strings.Contains(out, "NAME=template") || strings.Contains(out, "FAKE_SECRET") {
			t.Errorf("%s: the template beside the .env file: %v\n%s", dir, err, out)
		}
	}
	// The line's second way on, as it is written.
	out, err = run("allowed.yaml", "cat ./.env", outOnly+`, "`+secret+`"`)
	if err != nil || !strings.Contains(out, "FAKE_SECRET=read-me") || strings.Contains(out, "  .env: ") {
		t.Errorf("with the file named under fs.write: %v\n%s", err, out)
	}
}
