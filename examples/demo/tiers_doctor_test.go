// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package demo

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestTiersSceneShowsTheDoctorsFullReportRows: tego doctor answers in at most five lines and keeps its rows, its
// matrix and its summary line under --verbose, so a scene that ran it plain showed none of them. The scene asks for
// the full report and keeps the rows of every state a row prints in (ok, off, skip, FAIL) and the summary: line that
// says what each tier above the reached one needs. A stand-in tego answers the plain command with the brief and
// --verbose with the report's shapes.
func TestTiersSceneShowsTheDoctorsFullReportRows(t *testing.T) {
	dir := t.TempDir()
	stub := stubBin(t, map[string]string{
		"tego": `case "$*" in
"doctor --verbose")
  echo 'tego=test kernel: 6.17'
  echo 'ok   landlock: ok'
  echo 'ok   seccomp: ok'
  echo 'ok   cgroupv2: ok'
  echo 'skip fanotify: not asked'
  echo 'off  lsm: bpf is not in the kernel lsm= list'
  echo 'FAIL cgroupv2: stand-in failure'
  echo 'summary: tier landlock; cgroup needs root; bpflsm needs root, lsm'
  echo 'tier: landlock'
  echo 'missing for bpflsm: lsm'
  echo 'a line the scene does not keep' ;;
doctor)
  echo 'Ready: stand-in brief'
  echo '  Every check with its reason: tego doctor --verbose' ;;
esac
exit 0
`,
		"sudo": "echo 'sudo: a password is required' >&2\nexit 1\n",
	})
	env := []string{"PATH=" + stub + ":/usr/local/bin:/usr/bin:/bin", "HOME=" + dir,
		"DEMO_STAGE=" + filepath.Join(dir, "stage"), "DEMO_PORT=" + freePort(t)}
	demo := func(args ...string) (string, error) {
		cmd := exec.Command("sh", append([]string{"demo.sh"}, args...)...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	t.Cleanup(func() { _, _ = demo("reset") })
	out, err := demo("tiers")
	if err != nil {
		t.Fatalf("demo.sh tiers: %v\n%s", err, out)
	}
	i := strings.Index(out, "== Tier 1")
	if i < 0 {
		t.Fatalf("no tier 1 heading:\n%s", out)
	}
	doctor := out[:i]
	mustContain(t, "the doctor block", doctor, "ok   landlock: ok", "skip fanotify: not asked", "off  lsm: bpf is not in the kernel lsm= list",
		"FAIL cgroupv2: stand-in failure", "summary: tier landlock; cgroup needs root; bpflsm needs root, lsm", "tier: landlock", "missing for bpflsm: lsm")
	for _, gone := range []string{"a line the scene does not keep", "Ready: stand-in brief"} {
		if strings.Contains(doctor, gone) {
			t.Errorf("the doctor block shows %q:\n%s", gone, doctor)
		}
	}
}
