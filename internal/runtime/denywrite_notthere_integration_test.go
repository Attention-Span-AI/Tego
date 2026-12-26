// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ownEntryProbeHead is what each probe of a contract's own deny_write entries starts with: one "<case> <action> <result>"
// line per attempt in out/results, the result "ok" or the errno's name.
const ownEntryProbeHead = `import errno, os, sys, time
root = sys.argv[1]
O = lambda r: os.path.join(root, 'out', r)
M = lambda r: os.path.join(root, 'made', r)
res = open(O('results'), 'w')
def attempt(case, op, fn):
    try:
        fn(); r = 'ok'
    except OSError as e:
        r = errno.errorcode.get(e.errno, str(e.errno))
    res.write('%s %s %s\n' % (case, op, r)); res.flush()
def write(p):
    with open(p, 'w') as f: f.write('x\n')
def change(p):
    with open(p, 'r+') as f: f.write('y')
def read(p):
    with open(p) as f: f.read()
def onto(p):
    write(O('tmp')); os.rename(O('tmp'), p)
`

// ownEntryScene is one run of probe under a contract whose own deny_write entries are entries.
type ownEntryScene struct {
	tier, plane string // plane is "" where none decides
	write       string // the write entries, as the contract spells them
	entries     []string
	probe       string            // after ownEntryProbeHead
	lay         func(out string)  // lays out/ before the run
	during      func(out string)  // the part another process has while the run runs, nil for none
	want        map[string]string // each attempt's result
	refused     []string          // the entries a refused line names
}

// run runs the scene and checks each attempt's result, the plane the run decided on and the refused lines. Where a kernel
// plane decides, the supervisor's early refusal is left out, so only the plane can refuse.
func (sc ownEntryScene) run(t *testing.T, bin string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("the agent is a python3 script: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(python)
	if err != nil {
		t.Fatal(err)
	}
	var quoted []string
	for _, e := range sc.entries {
		quoted = append(quoted, fmt.Sprintf("%q", e))
	}
	contract := fmt.Sprintf(`version: 0
name: iownentries
command: [%q]
tier: landlock
fs:
  write: [%s]
  deny_write: [%s]
exec:
  allow: [%q, %q]
env:
  pass: ["PATH", "HOME"]
limits:
  pids: 64
record: full
`, python, sc.write, strings.Join(quoted, ", "), python, resolved)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "probe.py"), []byte(ownEntryProbeHead+sc.probe+"res.close()\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &askReadScene{bin: bin}
	s.f = newFixtureIn(t, root, contract, nil) // makes out/
	sc.lay(s.f.out)
	runContract := strings.Replace(contract, "tier: landlock\n", "tier: "+sc.tier+"\n", 1)
	if err := os.WriteFile(filepath.Join(root, "agent.yaml"), []byte(runContract), 0o600); err != nil {
		t.Fatal(err)
	}
	agentOwnsTree(t, s.f.out)
	agentOwns(t, root, filepath.Join(root, "agent.yaml"), filepath.Join(root, "probe.py"))
	agentReaches(t, filepath.Join(s.f.out, "x"))
	s.env = isolatedEnv(t, s.f)
	if sc.plane != "" {
		s.env = append(s.env, "TEGO_TEST_PLANE="+sc.plane)
	}
	if sc.tier != "landlock" {
		requireStrictPlane(t, s, sc.tier, sc.plane)
		if sc.plane != "fanotify" {
			s.env = append(s.env, "TEGO_TEST_DENYWRITE_PLANE_ONLY=1")
		}
	}
	run := s.tego(t, "run", filepath.Join(root, "agent.yaml"), "--", python, filepath.Join(root, "probe.py"), root)
	run.Dir = root
	var out bytes.Buffer
	run.Stdout, run.Stderr = &out, &out
	if err := run.Start(); err != nil {
		t.Fatal(err)
	}
	if sc.during != nil {
		sc.during(s.f.out)
	}
	if err := run.Wait(); err != nil {
		t.Fatalf("tego run at %s %s: %v\n%s", sc.tier, sc.plane, err, out.String())
	}
	raw, err := os.ReadFile(filepath.Join(s.f.out, "results"))
	if err != nil {
		t.Fatalf("the probe left no results: %v\n%s", err, out.String())
	}
	t.Logf("OWNENTRIES %s/%s\n%s", sc.tier, sc.plane, raw)
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if f := strings.Fields(line); len(f) == 3 {
			got[f[0]+" "+f[1]] = f[2]
		}
	}
	for k, want := range sc.want {
		if got[k] != want {
			t.Errorf("%s ended %q, want %q", k, got[k], want)
		}
	}
	dirs := runDirs(t, s.f.root)
	if len(dirs) != 1 {
		t.Fatalf("want one run under %s, have %v", s.f.root, dirs)
	}
	var start record.RunStartPayload
	refused := map[string]bool{}
	for _, e := range events(t, dirs[0]) {
		if e.Kind == record.KindRunStart {
			if err := e.DecodePayload(&start); err != nil {
				t.Fatal(err)
			}
		}
		if e.Kind == record.KindFS && e.Verdict == record.VerdictRefused {
			refused[e.Rule] = true
		}
	}
	// A table the plane cannot hold would put tier cgroup on the listener, whose best-effort refusals end the same way.
	if start.Tier != sc.tier || (sc.tier != "landlock" && start.DecisionPlane != sc.plane) {
		t.Errorf("the run ran at %s/%s, not %s/%s", start.Tier, start.DecisionPlane, sc.tier, sc.plane)
	}
	for _, entry := range sc.refused {
		if rule := "fs.deny_write[" + entry + "]"; !refused[rule] {
			t.Errorf("no refused line names %s: %v", rule, refused)
		}
	}
}

// atRoot runs the scene at each of planes, as root.
func (sc ownEntryScene) atRoot(t *testing.T, planes []struct{ tier, plane string }) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: tiers cgroup and bpflsm")
	}
	if _, _, ok := agentUID(t); !ok {
		t.Skip("needs SUDO_UID naming the invoking user, as `sudo go test` and test/vm/root-suites.sh give")
	}
	bin := tegoBPFBinary(t)
	for _, tc := range planes {
		t.Run(tc.tier+"/"+tc.plane, func(t *testing.T) {
			at := sc
			at.tier, at.plane = tc.tier, tc.plane
			at.run(t, bin)
		})
	}
}

// linkOut makes the symlink out/name to target.
func linkOut(t *testing.T, out, name, target string) {
	t.Helper()
	if err := os.Symlink(target, filepath.Join(out, name)); err != nil {
		t.Fatal(err)
	}
}

// notThereScene is a contract whose own entries name places that are not there: a file, a file in a folder that is not
// there either, a file through a link, a link that leads to nothing, and a file in a write folder the run itself makes.
func notThereScene(t *testing.T) ownEntryScene {
	return ownEntryScene{
		write:   `"./out/", "./made/"`,
		entries: []string{"./out/new.yml", "./out/ci/deploy.yml", "./out/link/held", "./out/dangling", "./made/keep"},
		lay: func(out string) {
			if err := os.Mkdir(filepath.Join(out, "real"), 0o755); err != nil {
				t.Fatal(err)
			}
			linkOut(t, out, "link", "real")
			linkOut(t, out, "dangling", "real/later")
		},
		probe: `attempt('file', 'make', lambda: write(O('new.yml')))
attempt('file', 'mkdir', lambda: os.mkdir(O('new.yml')))
attempt('file', 'rename-onto', lambda: onto(O('new.yml')))
attempt('file', 'symlink', lambda: os.symlink('free', O('new.yml')))
attempt('folder', 'mkdir', lambda: os.mkdir(O('ci')))
attempt('link', 'unlink', lambda: os.unlink(O('link')))
attempt('link', 'make-landing', lambda: write(O('real/held')))
attempt('dangling', 'unlink', lambda: os.unlink(O('dangling')))
attempt('dangling', 'make-landing', lambda: write(O('real/later')))
attempt('made', 'make', lambda: write(M('keep')))
attempt('free', 'file', lambda: write(O('new.yaml')))
attempt('free', 'folder', lambda: os.mkdir(O('ci2')))
attempt('free', 'landing', lambda: write(O('real/x')))
attempt('free', 'made', lambda: write(M('x')))
`,
		want: map[string]string{
			"file make":             "EACCES",
			"file mkdir":            "EACCES",
			"file rename-onto":      "EACCES",
			"file symlink":          "EACCES",
			"folder mkdir":          "EACCES",
			"link unlink":           "EACCES",
			"link make-landing":     "EACCES",
			"dangling unlink":       "EACCES",
			"dangling make-landing": "EACCES",
			"made make":             "EACCES",
			"free file":             "ok",
			"free folder":           "ok",
			"free landing":          "ok",
			"free made":             "ok",
		},
		refused: []string{"./out/new.yml", "./out/ci/deploy.yml", "./out/link/held", "./out/dangling", "./made/keep"},
	}
}

// TestIntegrationDeclaredDenyWriteNotThereYet: a declared deny_write entry holds a place that is not there yet (ADR
// 0177), best effort at tier landlock, and what lies beside it stays writable.
func TestIntegrationDeclaredDenyWriteNotThereYet(t *testing.T) {
	sc := notThereScene(t)
	sc.tier = "landlock"
	sc.run(t, tegoBinary(t))
}

// TestRootDeclaredDenyWriteNotThereYet is the same at the root tiers, where the decision plane holds the names alone, and
// on tier cgroup's fanotify listener, where the supervisor does.
func TestRootDeclaredDenyWriteNotThereYet(t *testing.T) {
	notThereScene(t).atRoot(t, append(strictPlanes[:len(strictPlanes):len(strictPlanes)], struct{ tier, plane string }{"cgroup", "fanotify"}))
}

// TestRootDenyWriteEntriesThatAreOneFile: two entries on two hard links of one file, and two through two hard links of
// one symlink, are one row each in the kernel, so the plane holds the table and refuses under every name, a third link of
// the file that no entry names included.
func TestRootDenyWriteEntriesThatAreOneFile(t *testing.T) {
	ownEntryScene{
		write:   `"./out/"`,
		entries: []string{"./out/a", "./out/b", "./out/l1/x", "./out/l2/y"},
		lay: func(out string) {
			if err := os.Mkdir(filepath.Join(out, "real"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(out, "a"), []byte("x\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			linkOut(t, out, "l1", "real")
			for to, from := range map[string]string{"b": "a", "c": "a", "l2": "l1"} {
				if err := os.Link(filepath.Join(out, from), filepath.Join(out, to)); err != nil {
					t.Fatal(err)
				}
			}
		},
		probe: `attempt('file', 'change-a', lambda: change(O('a')))
attempt('file', 'change-b', lambda: change(O('b')))
attempt('file', 'change-c', lambda: change(O('c')))
attempt('file', 'unlink-a', lambda: os.unlink(O('a')))
attempt('file', 'rename-b', lambda: os.rename(O('b'), O('b2')))
attempt('file', 'read', lambda: read(O('b')))
attempt('link', 'unlink-l1', lambda: os.unlink(O('l1')))
attempt('link', 'rename-l2', lambda: os.rename(O('l2'), O('l3')))
attempt('link', 'make-x', lambda: write(O('real/x')))
attempt('link', 'make-y', lambda: write(O('real/y')))
attempt('free', 'file', lambda: write(O('free')))
`,
		want: map[string]string{
			"file change-a":  "EACCES",
			"file change-b":  "EACCES",
			"file change-c":  "EACCES",
			"file unlink-a":  "EACCES",
			"file rename-b":  "EACCES",
			"file read":      "ok",
			"link unlink-l1": "EACCES",
			"link rename-l2": "EACCES",
			"link make-x":    "EACCES",
			"link make-y":    "EACCES",
			"free file":      "ok",
		},
	}.atRoot(t, strictPlanes)
}

// TestRootDenyWriteOfAFileAnotherProcessMade: another process makes a file at a held name, and one in a held folder, while
// the run runs. The plane refuses to open either for writing, as compile --test's bpflsm column says, and lets the run
// read them.
func TestRootDenyWriteOfAFileAnotherProcessMade(t *testing.T) {
	ownEntryScene{
		write:   `"./out/"`,
		entries: []string{"./out/new.yml", "./out/ci/deploy.yml"},
		lay:     func(string) {},
		during: func(out string) {
			testutil.EventuallyErr(t, func() error {
				_, err := os.Stat(filepath.Join(out, "ready"))
				return err
			}, "the agent's ready file")
			if err := os.Mkdir(filepath.Join(out, "ci"), 0o755); err != nil {
				t.Error(err)
			}
			for _, name := range []string{"new.yml", "ci/deploy.yml", "beside"} {
				if err := os.WriteFile(filepath.Join(out, name), []byte("x\n"), 0o644); err != nil {
					t.Error(err)
				}
			}
			agentOwnsTree(t, out)
			if err := os.WriteFile(filepath.Join(out, "owned"), nil, 0o644); err != nil {
				t.Error(err)
			}
		},
		probe: `write(O('ready'))
for _ in range(6000):
    if os.path.exists(O('owned')): break
    time.sleep(0.01)
attempt('file', 'read', lambda: read(O('new.yml')))
attempt('file', 'change', lambda: change(O('new.yml')))
attempt('file', 'append', lambda: open(O('new.yml'), 'a').close())
attempt('folder', 'read', lambda: read(O('ci/deploy.yml')))
attempt('folder', 'change', lambda: change(O('ci/deploy.yml')))
attempt('free', 'change', lambda: change(O('beside')))
`,
		want: map[string]string{
			"file read":     "ok",
			"file change":   "EACCES",
			"file append":   "EACCES",
			"folder read":   "ok",
			"folder change": "EACCES",
			"free change":   "ok",
		},
		refused: []string{"./out/new.yml", "./out/ci/deploy.yml"},
	}.atRoot(t, strictPlanes)
}
