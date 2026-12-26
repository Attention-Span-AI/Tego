// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && (amd64 || arm64)

package supervisor

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestMkdirOfWhatIsThereIsTheKernelsAnswer: a mkdir the rules refuse answers EEXIST and leaves no line where its name is
// there already, as the kernel answers it with no rules at all (the same call is made outside the listener first): a
// folder, a file, a link that leads nowhere, "." and "/", in a protected place and outside every write entry. A name that
// is not there stays refused with its line, one beneath a folder the walk cannot pass gets the refusal too, and
// nothing is made.
func TestMkdirOfWhatIsThereIsTheKernelsAnswer(t *testing.T) {
	dir := t.TempDir()
	held, outside := filepath.Join(dir, "work", "release"), filepath.Join(dir, "elsewhere")
	for _, d := range []string{filepath.Join(held, "sub"), outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(held, "file"), "x")
	if err := os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(held, "dangling")); err != nil {
		t.Fatal(err)
	}
	policy := func() *Policy {
		pol := testPolicy(nil, []agent.FSRule{{Path: filepath.Join(dir, "work"), Resolved: filepath.Join(dir, "work"), Kind: agent.FSWrite}}, nil)
		pol.Rules.Tier = backend.TierLandlock
		pol.Rules.DenyWrite = []agent.FSRule{{Path: held, Resolved: held, Kind: agent.FSDenyWrite, Raw: "./release/"}}
		return pol
	}
	at, err := unix.Open(held, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(at) //nolint:errcheck // O_PATH: nothing to flush
	for _, tc := range []struct {
		name, path string
		dirfd      int
		refused    bool
	}{
		{name: "the protected folder", path: held, dirfd: unix.AT_FDCWD},
		{name: "with a slash", path: held + "/", dirfd: unix.AT_FDCWD},
		{name: "a folder in it, by descriptor", path: "sub", dirfd: at},
		{name: "a file in it", path: filepath.Join(held, "file"), dirfd: unix.AT_FDCWD},
		{name: "a link that leads nowhere", path: filepath.Join(held, "dangling"), dirfd: unix.AT_FDCWD},
		{name: "the folder itself, by descriptor", path: ".", dirfd: at},
		{name: "the folder above, by descriptor", path: "sub/..", dirfd: at},
		{name: "the root", path: "/", dirfd: unix.AT_FDCWD},
		{name: "outside every write entry", path: outside, dirfd: unix.AT_FDCWD},
		{name: "a new name in it", path: filepath.Join(held, "new"), dirfd: unix.AT_FDCWD, refused: true},
		{name: "a new name outside", path: filepath.Join(outside, "new"), dirfd: unix.AT_FDCWD, refused: true},
		{name: "beneath a folder that is not there", path: "none/..", dirfd: at, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.refused {
				if err := unix.Mkdirat(tc.dirfd, tc.path, 0o755); !errors.Is(err, unix.EEXIST) {
					t.Fatalf("the kernel alone answers %v, want EEXIST", err)
				}
			}
			asked, sink, err := heldMutations(t, mutationNRs, policy(),
				func() error { return unix.Mkdirat(tc.dirfd, tc.path, 0o755) }, nil, func(ask.Summary) bool { return true })
			if len(asked) != 0 {
				t.Fatalf("asked %+v", asked)
			}
			lines := sink.all()
			if !tc.refused {
				if !errors.Is(err, unix.EEXIST) || len(lines) != 0 {
					t.Fatalf("answered %v with %d lines, want EEXIST and none", err, len(lines))
				}
				return
			}
			if len(lines) != 1 || lines[0].Verdict != record.VerdictRefused {
				t.Fatalf("lines %+v (answer %v), want one refusal", lines, err)
			}
		})
	}
	if _, err := os.Lstat(filepath.Join(held, "new")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the refused folder was made: %v", err)
	}
}

// inOwnLandlockDomain puts the calling thread in a Landlock domain that refuses no file access the test makes, so what
// changes for it is which processes it may look into.
func inOwnLandlockDomain() error {
	rs, err := sys.LandlockCreateRulesetFD(&sys.LandlockRulesetAttr{Handled_access_fs: unix.LANDLOCK_ACCESS_FS_MAKE_CHAR})
	if err != nil {
		return err
	}
	defer rs.Close() //nolint:errcheck // the domain is in force, or the restriction's own error is returned
	return rs.Borrow(func(fd int) error { return sys.LandlockRestrictSelf(fd, 0) })
}

// TestMkdirThroughAnotherProcessStaysRefused: a name behind the /proc entries of a process outside the run's Landlock
// domain keeps its refusal and its line, whether it is there or not: the task's own stat of it is refused, and the mkdir
// says no more. The task's own entries answer as any other name does.
func TestMkdirThroughAnotherProcessStaysRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "there", "present"), 0o755); err != nil {
		t.Fatal(err)
	}
	pid := strconv.Itoa(spawnTask(t, filepath.Join(dir, "there")))
	for _, tc := range []struct {
		name string
		stat error // what the task's own stat says; nil where it finds the name
		own  bool
	}{
		{name: pid + "/cwd/present", stat: unix.EACCES},
		{name: pid + "/cwd/absent", stat: unix.EACCES},
		{name: pid + "/cwd/.", stat: unix.EACCES},
		{name: pid + "/cwd/present/..", stat: unix.EACCES},
		{name: pid + "/root/etc", stat: unix.EACCES},
		{name: pid + "/fdinfo/0", stat: unix.EACCES},
		{name: pid + "/fdinfo/999", stat: unix.EACCES},
		{name: pid},
		{name: pid + "/fdinfo"}, // the walk ends at the other process's folder, which only its end check sees
		{name: "self/cwd/.", own: true},
		{name: "self/root/etc", own: true},
		{name: "thread-self/fd", own: true},
		{name: "sys/kernel", own: true},
	} {
		t.Run(strings.Replace(tc.name, pid, "PID", 1), func(t *testing.T) {
			pol := testPolicy(nil, []agent.FSRule{{Path: filepath.Join(dir, "work"), Resolved: filepath.Join(dir, "work"), Kind: agent.FSWrite}}, nil)
			pol.Rules.Tier = backend.TierLandlock
			p := "/proc/" + tc.name
			var domain, stat error
			_, sink, err := heldMutations(t, mutationNRs, pol, func() error {
				if domain = inOwnLandlockDomain(); domain != nil {
					return domain
				}
				var st unix.Stat_t
				stat = unix.Stat(p, &st)
				return unix.Mkdirat(unix.AT_FDCWD, p, 0o755)
			}, nil, func(ask.Summary) bool { return true })
			if domain != nil {
				t.Fatalf("the Landlock domain: %v", domain)
			}
			if !errors.Is(stat, tc.stat) {
				t.Fatalf("the task's own stat says %v, want %v", stat, tc.stat)
			}
			want, lines := unix.EACCES, 1
			switch {
			case tc.own:
				want, lines = unix.EEXIST, 0
			case tc.stat == nil:
				want = unix.EEXIST // the kernel's own answer: the call is continued for Landlock to refuse
			}
			if got := len(sink.all()); !errors.Is(err, want) || got != lines {
				t.Fatalf("mkdir answered %v with %d lines, want %v with %d", err, got, want, lines)
			}
		})
	}
}

// TestMkdirOfWhatIsThereLeavesABlockAndAnObserveRun: a live block that alone refuses a folder that is there still refuses
// it under its own rule, and an observe run leaves the kernel's EEXIST and its observed line.
func TestMkdirOfWhatIsThereLeavesABlockAndAnObserveRun(t *testing.T) {
	work := t.TempDir()
	there := filepath.Join(work, "there")
	mustWrite(t, filepath.Join(there, "f"), "x")
	run := func(write string, observe bool, opts Options) (*record.Event, error) {
		pol := testPolicy(nil, []agent.FSRule{{Path: write, Resolved: write, Kind: agent.FSWrite}}, nil)
		pol.Rules.Tier, pol.Observe = backend.TierLandlock, observe
		_, sink, err := heldMutationsWith(t, mutationNRs, pol, opts,
			func() error { return unix.Mkdirat(unix.AT_FDCWD, there, 0o755) }, nil, func(ask.Summary) bool { return true })
		return sink.one(t), err
	}
	block := liveSet(t, "write", there)
	ev, err := run(work, false, Options{LiveBlocks: func() *liveblock.Set { return block }})
	if !errors.Is(err, unix.EACCES) || ev.Verdict != record.VerdictRefused || !strings.HasPrefix(ev.Rule, "live.block[write:") {
		t.Errorf("under a live block: %v, line %+v", err, ev)
	}
	ev, err = run(filepath.Join(work, "elsewhere"), true, Options{})
	if !errors.Is(err, unix.EEXIST) || ev.Verdict != record.VerdictObserved {
		t.Errorf("in an observe run: %v, line %+v", err, ev)
	}
}
