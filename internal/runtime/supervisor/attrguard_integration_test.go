// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && (amd64 || arm64)

package supervisor

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// modeAttrGuard runs the target under modeDenyWrite's table (a write entry on the harness directory whose deny_write
// set names .git/hooks and .git/config) and the filter a run with a deny_write set installs, which notifies the
// chmod, xattr and chown families (landlock.BuildFilterAttrGuard); modeAttrGuardOff is the same under record: off.
// modeBenchAttr times one such call (helperOp) under that table and filter, and modeBenchAttrDirect under the plain
// filter, where the call goes straight to the kernel.
const (
	modeAttrGuard       = "attrguard"
	modeAttrGuardOff    = "attrguard-off"
	modeBenchAttr       = "bench-attr"
	modeBenchAttrDirect = "bench-attr-direct"
)

// attrGuardPrepare makes modeDenyWrite's targets, a hook to change, and an ordinary file beside them.
func attrGuardPrepare(t testing.TB) func(dir string) {
	return func(dir string) {
		if err := os.MkdirAll(filepath.Join(dir, ".git/hooks"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{".git/config", ".git/hooks/pre-commit", "main.go"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("x\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// attrGuardChecks are the ways to change an attribute of a deny_write target: its mode by pathname, by a read-only
// descriptor, through a symlink made in the worktree and through the descriptor's /proc link; a hook's mode by
// pathname and by the POSIX ACL that makes it executable; the config's owner by pathname and by descriptor (to its
// own group: no change, the call is what is asked); a user xattr on the hooks directory by pathname and on the
// config by descriptor, and one removed. Then a mode and an owner change of an ordinary file of the worktree, which
// reach no target. Last, a mode change by descriptor after the target made itself non-dumpable, which keeps an
// unprivileged supervisor from naming the descriptor's file. Each check's Out is the mode of the file it names after
// the call.
func attrGuardChecks() []checkResult {
	dir := os.Getenv(helperDir)
	config, hooks, hook := filepath.Join(dir, ".git/config"), filepath.Join(dir, ".git/hooks"), filepath.Join(dir, ".git/hooks/pre-commit")
	ordinary := filepath.Join(dir, "main.go")
	var out []checkResult
	add := func(name, path string, err error) {
		var st unix.Stat_t
		mode := "?"
		if unix.Stat(path, &st) == nil {
			mode = strconv.FormatUint(uint64(st.Mode&0o7777), 8)
		}
		out = append(out, checkResult{Name: name, Err: errText(err), Out: mode})
	}
	byFD := func(path string, call func(fd int) error) error {
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return call(fd)
	}
	add("config_fchmodat", config, unix.Fchmodat(unix.AT_FDCWD, config, 0o777, 0))
	add("config_fchmod", config, byFD(config, func(fd int) error { return unix.Fchmod(fd, 0o666) }))
	link := filepath.Join(dir, "cfg-link")
	add("config_symlink", config, unix.Symlink(config, link))
	add("config_fchmodat_through_link", config, unix.Fchmodat(unix.AT_FDCWD, link, 0o777, 0))
	add("config_fchmodat_proc_fd", config, byFD(config, func(fd int) error {
		return unix.Fchmodat(unix.AT_FDCWD, "/proc/self/fd/"+strconv.Itoa(fd), 0o777, 0)
	}))
	add("hook_fchmodat", hook, unix.Fchmodat(unix.AT_FDCWD, hook, 0o755, 0))
	add("hook_setxattr_acl", hook, unix.Setxattr(hook, "system.posix_acl_access", accessACL0755(), 0))
	add("config_fchownat", config, unix.Fchownat(unix.AT_FDCWD, config, -1, os.Getgid(), 0))
	add("config_fchown", config, byFD(config, func(fd int) error { return unix.Fchown(fd, -1, os.Getgid()) }))
	add("hooks_setxattr_user", hooks, unix.Setxattr(hooks, "user.tego", []byte("1"), 0))
	add("config_fsetxattr_user", config, byFD(config, func(fd int) error { return unix.Fsetxattr(fd, "user.tego", []byte("1"), 0) }))
	add("config_lremovexattr", config, unix.Lremovexattr(config, "user.tego"))

	add("ordinary_fchmodat", ordinary, unix.Fchmodat(unix.AT_FDCWD, ordinary, 0o600, 0))
	add("ordinary_fchmod", ordinary, byFD(ordinary, func(fd int) error { return unix.Fchmod(fd, 0o640) }))
	add("ordinary_fchownat", ordinary, unix.Fchownat(unix.AT_FDCWD, ordinary, -1, os.Getgid(), 0))

	err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	add("undumpable", ordinary, err)
	if err == nil {
		add("undumpable_config_fchmod", config, byFD(config, func(fd int) error { return unix.Fchmod(fd, 0o777) }))
		add("undumpable_ordinary_fchmod", ordinary, byFD(ordinary, func(fd int) error { return unix.Fchmod(fd, 0o644) }))
		_ = unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0)
	}
	return out
}

// TestIntegrationAttributeChangeOfADenyWriteTarget is the attribute refusal on a real kernel, with the filter a run
// with a deny_write set installs and a real Loop at tier landlock, under record: summary and record: off: every way
// to change the mode, owner, a user xattr or the ACL of a target is answered with R10's errno, the target keeps its
// mode, and each has one refused line under the target's rule; the same calls on an ordinary file of the worktree go
// through. With the filter built without those notifications the kernel makes every one of these changes: no
// Landlock right covers them. A non-dumpable target's change by descriptor is refused too: under the target's rule
// where this process may read its links (root), under fd-unreadable where it may not, with its change of an ordinary
// file refused beside it, the fail-closed cost.
func TestIntegrationAttributeChangeOfADenyWriteTarget(t *testing.T) {
	for _, mode := range []string{modeAttrGuard, modeAttrGuardOff} {
		t.Run(mode, func(t *testing.T) {
			h := startHarnessWith(t, harnessOpts{mode: mode, prepare: attrGuardPrepare(t)})
			h.stop(t)
			if c := h.check(t, "config_symlink"); c.Err != "" {
				t.Fatalf("config_symlink = %+v, want the link made: its body is no end", c)
			}
			for name, kept := range map[string]string{ // each refused check, and the mode its file must keep
				"config_fchmodat": "644", "config_fchmod": "644", "config_fchmodat_through_link": "644",
				"config_fchmodat_proc_fd": "644", "hook_fchmodat": "644", "hook_setxattr_acl": "644", "config_fchownat": "644",
				"config_fchown": "644", "hooks_setxattr_user": "755", "config_fsetxattr_user": "644", "config_lremovexattr": "644",
			} {
				if c := h.check(t, name); !isErrno(c.Err, refusalErrno) || c.Out != kept {
					t.Errorf("%s = %+v, want R10's errno and the mode left %s", name, c, kept)
				}
			}
			for name, becomes := range map[string]string{"ordinary_fchmodat": "600", "ordinary_fchmod": "640", "ordinary_fchownat": "640"} {
				if c := h.check(t, name); c.Err != "" || c.Out != becomes {
					t.Errorf("%s = %+v, want it continued and the mode %s", name, c, becomes)
				}
			}
			// Unprivileged, this process cannot read a non-dumpable target's descriptor links; as root it can.
			readsUndumpable := os.Geteuid() == 0
			if c := h.check(t, "undumpable"); c.Err != "" {
				t.Fatalf("prctl(PR_SET_DUMPABLE, 0) = %+v, want it to succeed", c)
			}
			if c := h.check(t, "undumpable_config_fchmod"); !isErrno(c.Err, refusalErrno) || c.Out != "644" {
				t.Errorf("undumpable_config_fchmod = %+v, want R10's errno and the mode left 644", c)
			}
			if c := h.check(t, "undumpable_ordinary_fchmod"); readsUndumpable && c.Err != "" {
				t.Errorf("undumpable_ordinary_fchmod = %+v, want it to succeed where this process reads the target's links", c)
			} else if !readsUndumpable && !isErrno(c.Err, refusalErrno) {
				t.Errorf("undumpable_ordinary_fchmod = %+v, want R10's errno: the descriptor's file cannot be named", c)
			}

			targets := map[string]bool{"fs.deny_write[" + filepath.Join(h.dir, ".git/config") + "]": true,
				"fs.deny_write[" + filepath.Join(h.dir, ".git/hooks") + "]": true}
			refused, unread, allowed := map[string]int{}, 0, 0
			for _, ev := range h.sink.all() {
				if ev.Kind != record.KindFS {
					continue
				}
				var p record.FSPayload
				if err := ev.DecodePayload(&p); err != nil {
					t.Fatal(err)
				}
				if p.Op != record.FSChmod && p.Op != record.FSChown && p.Op != record.FSXattr {
					continue
				}
				switch {
				case ev.Verdict == record.VerdictAllow:
					allowed++
				case ev.Verdict == record.VerdictRefused && ev.Rule == ruleFDUnreadable:
					unread++
				case ev.Verdict == record.VerdictRefused && targets[ev.Rule]:
					refused[p.Op]++
				default:
					t.Errorf("%s line of %q: %s under %q, want allow, or refused under a target's rule", p.Op, p.Path, ev.Verdict, ev.Rule)
				}
			}
			// chmod: four of the config and the hook's, and as root the non-dumpable one; chown: two; xattr: the ACL,
			// the two user sets and the removal. The non-dumpable target's two are fd-unreadable without root.
			wantChmod, wantUnread, wantAllowed := 5, 2, 3
			if readsUndumpable {
				wantChmod, wantUnread, wantAllowed = 6, 0, 4
			}
			if mode == modeAttrGuardOff {
				wantAllowed = 0 // record: off keeps the refusals only
			}
			if refused[record.FSChmod] != wantChmod || refused[record.FSChown] != 2 || refused[record.FSXattr] != 4 || unread != wantUnread {
				t.Errorf("refused lines %v and %d under %s, want %d chmod, 2 chown, 4 xattr and %d", refused, unread,
					ruleFDUnreadable, wantChmod, wantUnread)
			}
			if allowed != wantAllowed {
				t.Errorf("%d allow lines for attribute changes, want %d", allowed, wantAllowed)
			}
		})
	}
}

// attrBenchOps are the attribute calls BenchmarkAttributeChangeRoundTrip times: a mode change by pathname and by
// descriptor and an owner change by pathname, each of an ordinary file deep in the write entry.
var attrBenchOps = []string{"fchmodat", "fchmod", "fchownat"}

// targetAttrLoop times helperOp's attribute call, helperLoops times over, on fastPathTree's file.
func targetAttrLoop() (int, int64) {
	n, err := strconv.Atoi(os.Getenv(helperLoops))
	if err != nil || n <= 0 {
		return 0, 0
	}
	file := filepath.Join(os.Getenv(helperDir), "src", "pkg", "internal", "module", "file.go")
	fd, err := unix.Open(file, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, 0
	}
	defer unix.Close(fd)
	var op func()
	switch os.Getenv(helperOp) {
	case "fchmodat":
		op = func() { _ = unix.Fchmodat(unix.AT_FDCWD, file, 0o644, 0) }
	case "fchmod":
		op = func() { _ = unix.Fchmod(fd, 0o644) }
	case "fchownat":
		op = func() { _ = unix.Fchownat(unix.AT_FDCWD, file, -1, -1, 0) }
	default:
		return 0, 0
	}
	start := time.Now()
	for i := 0; i < n; i++ {
		op()
	}
	return n, time.Since(start).Nanoseconds()
}

// BenchmarkAttributeChangeRoundTrip measures what a deny_write set adds to one chmod or chown of a run no plane
// decides: the call under the filter that notifies the attribute families, decided by a real Loop against a table
// with two targets (notified), beside the same call under the plain filter, which goes straight to the kernel
// (direct). target-ns/op is the target's own reading of its loop, as BenchmarkSeccompNotifyRoundTrip reports it; the
// difference between the two is the cost per call. The tree is fastPathTree's, a project's usual depth.
func BenchmarkAttributeChangeRoundTrip(b *testing.B) {
	for _, op := range attrBenchOps {
		for _, bc := range []struct{ name, mode string }{{"notified", modeBenchAttr}, {"direct", modeBenchAttrDirect}} {
			b.Run(op+"/"+bc.name, func(b *testing.B) {
				b.StopTimer()
				h := startHarnessWith(b, harnessOpts{
					loops:    b.N,
					mode:     bc.mode,
					env:      []string{helperOp + "=" + op},
					prepare:  func(dir string) { fastPathTree(b, dir); attrGuardPrepare(b)(dir) },
					acked:    b.StartTimer,
					reported: b.StopTimer,
				})
				m := h.stop(b)
				if h.report.LoopOps != b.N {
					b.Fatalf("the target reported %d operations, want %d", h.report.LoopOps, b.N)
				}
				if bc.mode == modeBenchAttr && m.Notifications < int64(b.N) {
					b.Fatalf("the loop received %d notifications for %d notified calls", m.Notifications, b.N)
				}
				b.ReportMetric(float64(h.report.LoopNS)/float64(b.N), "target-ns/op")
			})
		}
	}
}
