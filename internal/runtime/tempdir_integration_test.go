// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The folder env.set.TMPDIR names inside a write entry, made by a real run (SEMANTICS §2): as the user at tier landlock,
// as root at tier landlock with the agent dropped to the invoking user (the root suites run these same tests), and as
// root at the root tiers. The write entry is ./out/state/, which the run makes; ./out/ is the agent's and no entry.

// tempDirAgent is the agent of these runs, started as /bin/sh agent.sh <what>: "write" makes a file with mktemp, which
// puts it in TMPDIR, writes a word in it and names it in out/state/name; "plant" replaces TMPDIR's folder with a link
// to a folder the agent could make, as an earlier run's agent may; anything else does nothing.
const tempDirAgent = `case "$1" in
write) f=$(mktemp) && echo made > "$f" && echo "$f" > out/state/name ;;
plant) rmdir out/state/tmp && ln -s "$(pwd)/out/elsewhere" out/state/tmp ;;
esac
`

// tempDirFixture is a fixture whose one write entry, ./out/state/, is missing, with env.set.TMPDIR tmpdir and the agent
// script in agent.sh.
func tempDirFixture(t *testing.T, tmpdir string) *fixture {
	t.Helper()
	f := newFixture(t, fmt.Sprintf(`version: 0
name: itempdir
command: ["/bin/sh"]
tier: landlock
fs:
  write: ["./out/state/"]
exec:
  allow: ["/bin/sh", "/bin/mktemp", "/bin/rmdir", "/bin/ln"]
env:
  pass: ["PATH", "HOME"]
  set:
    TMPDIR: %q
limits:
  pids: 64
record: summary
`, tmpdir))
	script := filepath.Join(f.dir, "agent.sh")
	if err := os.WriteFile(script, []byte(tempDirAgent), 0o600); err != nil {
		t.Fatal(err)
	}
	agentReaches(t, script)
	agentOwns(t, script)
	return f
}

// runTempDirAgent runs the fixture's agent with what, in process, at the fixture's tier, and fails the test unless it
// ends 0.
func runTempDirAgent(t *testing.T, f *fixture, what string) {
	t.Helper()
	res, err := Run(context.Background(), f.rt, []string{"/bin/sh", "agent.sh", what}, f.deps(t, nil))
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("run of agent.sh %s: %+v %v", what, res, err)
	}
}

// agentIDs is the uid and gid the run's agent runs as: this process's, or, as root, those of the user the launch drops to.
func agentIDs(t *testing.T) (uid, gid uint32) {
	t.Helper()
	if u, g, ok := agentUID(t); ok {
		return uint32(u), uint32(g)
	}
	return uint32(os.Geteuid()), uint32(os.Getegid())
}

// wantAgentsTempDir fails the test unless TMPDIR's folder, out/state/tmp of the project at dir, is a folder of the
// agent's, mode 0700, and holds the file the agent made with mktemp and named in out/state/name, with its word.
func wantAgentsTempDir(t *testing.T, dir string) {
	t.Helper()
	tmp := filepath.Join(dir, "out", "state", "tmp")
	fi, err := os.Lstat(tmp)
	if err != nil {
		t.Fatalf("TMPDIR's folder: %v", err)
	}
	uid, gid := agentIDs(t)
	if st := fi.Sys().(*syscall.Stat_t); !fi.IsDir() || fi.Mode().Perm() != 0o700 || st.Uid != uid || st.Gid != gid {
		t.Errorf("TMPDIR's folder is %v %d:%d, want a folder of mode 0700 that is the agent's %d:%d", fi.Mode(), st.Uid, st.Gid, uid, gid)
	}
	name, err := os.ReadFile(filepath.Join(dir, "out", "state", "name"))
	if err != nil {
		t.Fatalf("the agent named no file it made with mktemp: %v", err)
	}
	made := strings.TrimSpace(string(name))
	if !filepath.IsAbs(made) {
		made = filepath.Join(dir, made)
	}
	if filepath.Dir(made) != tmp {
		t.Errorf("mktemp made %s, not a file in TMPDIR's folder %s", made, tmp)
	}
	if b, err := os.ReadFile(made); err != nil || string(b) != "made\n" {
		t.Errorf("the file the agent made in TMPDIR holds %q (%v)", b, err)
	}
}

// TestIntegrationTempDirIsMadeForTheRun: a run makes its missing write entry and the folder TMPDIR names in it, mode
// 0700, the agent's, and the agent's programs make their temporary files there: with TMPDIR named from the project's
// folder and with a relative TMPDIR, which is read from the folder the run starts in.
func TestIntegrationTempDirIsMadeForTheRun(t *testing.T) {
	for _, tmpdir := range []string{"${TEGO_PROJECT_DIR}/out/state/tmp", "out/state/tmp", "./out/state/tmp"} {
		t.Run(strings.ReplaceAll(tmpdir, "/", "_"), func(t *testing.T) {
			f := tempDirFixture(t, tmpdir)
			runTempDirAgent(t, f, "write")
			wantAgentsTempDir(t, f.dir)
		})
	}
}

// TestIntegrationTempDirLinkAnEarlierRunLeftStays: a first run's agent replaces TMPDIR's folder with a link to a folder
// that is not there and that the agent's user could make. The next run starts, and the link is still a link and
// nothing is made where it leads.
func TestIntegrationTempDirLinkAnEarlierRunLeftStays(t *testing.T) {
	f := tempDirFixture(t, "out/state/tmp")
	runTempDirAgent(t, f, "plant")
	tmp, elsewhere := filepath.Join(f.dir, "out", "state", "tmp"), filepath.Join(f.dir, "out", "elsewhere")
	if target, err := os.Readlink(tmp); err != nil || target != elsewhere {
		t.Fatalf("the first run's agent left %q (%v) at TMPDIR's name, want a link to %s", target, err, elsewhere)
	}
	runTempDirAgent(t, f, "nothing")
	if target, err := os.Readlink(tmp); err != nil || target != elsewhere {
		t.Errorf("after the next run TMPDIR's name holds %q (%v), want the link to %s as it was", target, err, elsewhere)
	}
	if _, err := os.Lstat(elsewhere); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the next run made something where the link leads (%s): %v", elsewhere, err)
	}
}

// TestIntegrationTempDirOutsideEveryWriteEntryIsNotMade: a TMPDIR that lies in no write entry is not the run's to make,
// named from the project's folder or relative.
func TestIntegrationTempDirOutsideEveryWriteEntryIsNotMade(t *testing.T) {
	for _, tmpdir := range []string{"${TEGO_PROJECT_DIR}/out/scratch/tmp", "out/scratch/tmp"} {
		t.Run(strings.ReplaceAll(tmpdir, "/", "_"), func(t *testing.T) {
			f := tempDirFixture(t, tmpdir)
			runTempDirAgent(t, f, "nothing")
			if _, err := os.Lstat(filepath.Join(f.dir, "out", "scratch")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the run made a folder for a TMPDIR outside every write entry: %v", err)
			}
		})
	}
}

// TestRootTempDirAtARootTierIsTheAgents: root runs `tego run` at tier cgroup and at tier bpflsm, the agent dropped to the
// invoking user, and TMPDIR's folder is that user's, mode 0700, with the file the agent made in it.
func TestRootTempDirAtARootTierIsTheAgents(t *testing.T) {
	needRootLauncher(t)
	bin := tegoBPFBinary(t)
	for _, tier := range rootTiers {
		t.Run(tier, func(t *testing.T) {
			f := tempDirFixture(t, "out/state/tmp")
			path := filepath.Join(f.dir, "agent.yaml")
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			pinned := strings.Replace(string(b), "\ntier: landlock\n", "\ntier: "+tier+"\n", 1)
			if pinned == string(b) {
				t.Fatalf("the contract has no tier: landlock line to pin:\n%s", b)
			}
			if err := os.WriteFile(path, []byte(pinned), 0o600); err != nil {
				t.Fatal(err)
			}
			env := isolatedEnv(t, f)
			tego := func(args ...string) *exec.Cmd {
				cmd := exec.Command(bin, args...)
				cmd.Dir, cmd.Env = f.dir, env
				return cmd
			}
			requireRootTier(t, tego("doctor", "--require", tier), tier)
			if out, err := tego("run", path, "--", "/bin/sh", "agent.sh", "write").CombinedOutput(); err != nil {
				t.Fatalf("tego run at tier %s: %v\n%s", tier, err, out)
			}
			dirs := runDirs(t, f.root)
			if len(dirs) != 1 {
				t.Fatalf("run directories %v, want one", dirs)
			}
			if got := runStartPayload(t, events(t, dirs[0])).Tier; got != tier {
				t.Errorf("the run's tier is %q, want %q", got, tier)
			}
			wantAgentsTempDir(t, f.dir)
		})
	}
}
