// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package demo

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestSceneRunsSayWhenTegoDidNotRunThem: the network and presets scenes piped `tego run` through grep, so a tego
// that refused to start the run read as one that ran, and the scene went on to show the ledger lines of an earlier run
// of the same agent as this run's. With a stand-in tego whose run exits 3, the network and presets scenes say the run
// did not run and show no ledger line; one that exits 0 gets them.
func TestSceneRunsSayWhenTegoDidNotRunThem(t *testing.T) {
	for _, tc := range []struct {
		scene []string
		did   string // said when tego's run fails
		after string // shown only after a run that ran
	}{
		{[]string{"network"}, "(the network run did not run: exit 3", "The connection the contract allows"},
		{[]string{"presets"}, "(the preset run did not run: exit 3", "What is left on the machine"},
	} {
		for _, status := range []string{"0", "3"} {
			t.Run(strings.Join(tc.scene, "-")+"/exit"+status, func(t *testing.T) {
				dir := t.TempDir()
				stub := stubBin(t, map[string]string{"tego": "case \"$1\" in\nrun) echo '[agent] stand-in'; exit " + status + " ;;\nesac\nexit 0\n"})
				env := []string{"PATH=" + stub + ":/usr/local/bin:/usr/bin:/bin", "HOME=" + dir,
					"DEMO_STAGE=" + filepath.Join(dir, "stage"), "DEMO_PORT=" + freePort(t)}
				demo := func(args ...string) (string, error) {
					cmd := exec.Command("sh", append([]string{"demo.sh"}, args...)...)
					cmd.Env = env
					out, err := cmd.CombinedOutput()
					return string(out), err
				}
				t.Cleanup(func() { _, _ = demo("reset") })
				out, err := demo(tc.scene...)
				if err != nil {
					t.Fatalf("demo.sh %v: %v\n%s", tc.scene, err, out)
				}
				mustContain(t, "the run's output", out, "[agent] stand-in")
				if status == "0" {
					if strings.Contains(out, "did not run") || strings.Contains(out, "ended with exit") {
						t.Errorf("a run that ran was said not to:\n%s", out)
					}
					return
				}
				mustContain(t, "a failed run", out, tc.did)
				if strings.Contains(out, tc.after) {
					t.Errorf("after a run that exited 3, %q is shown:\n%s", tc.after, out)
				}
			})
		}
	}
}
