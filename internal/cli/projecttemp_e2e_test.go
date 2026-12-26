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

// TestIntegrationRunMakesItsTemporaryFolder is the whole chain at tier landlock, unprivileged: a contract whose only write
// entry is ./.tego/tmp/, run in a project with no .tego at all, compiles (the missing parent is the one the run makes), the
// run makes .tego and tmp as the agent with mode 0700, grants the folder it checked, and the agent writes its temporary
// file there; the folder holds its own .gitignore. A second run uses the folder as it is.
func TestIntegrationRunMakesItsTemporaryFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root the agent runs as the invoking user, who cannot reach the test's 0700 directories; the unprivileged run covers it")
	}
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("no /bin/bash")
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
	env := testutil.TegoEnv(t, w, "TEGO_CONFIG="+cfg, "TEGO_TEST_CHAIN_ANCHOR="+filepath.Join(own, "chain.log"), "HOME="+home)
	doctor := exec.Command(bin, "doctor", "--require", "landlock")
	doctor.Env = env
	testutil.RequireTier(t, doctor, "landlock")

	proj, ctr := filepath.Join(w, "proj"), filepath.Join(w, "contracts")
	for _, d := range []string{proj, ctr} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	contract := `version: 0
name: projecttemp
command: ["/bin/bash", "-c", "echo made > \"$TMPDIR/probe\" && echo wrote:$TMPDIR"]
tier: landlock
exec:
  allow: ["/bin/bash"]
fs:
  write: ["./.tego/tmp/"]
env:
  set: {TMPDIR: "${TEGO_PROJECT_DIR}/.tego/tmp"}
`
	cpath := filepath.Join(ctr, "agent.yaml")
	if err := os.WriteFile(cpath, []byte(contract), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		run := exec.Command(bin, "run", cpath)
		run.Dir, run.Env = proj, env
		out, err := run.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "wrote:") {
			t.Fatalf("run %d: %v\n%s", i, err, out)
		}
	}
	for path, mode := range map[string]os.FileMode{".tego": 0o700, ".tego/tmp": 0o700} {
		fi, err := os.Lstat(filepath.Join(proj, path))
		if err != nil || !fi.IsDir() || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v %v, want a folder of mode %o", path, fi, err, mode)
		}
	}
	for path, want := range map[string]string{".tego/tmp/probe": "made\n", ".tego/tmp/.gitignore": "*\n"} {
		if b, err := os.ReadFile(filepath.Join(proj, path)); err != nil || string(b) != want {
			t.Errorf("%s = %q, %v; want %q", path, b, err, want)
		}
	}
}
