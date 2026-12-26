// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// probeCall is one call of the probes' syscalls a test may fail (failProbes): which call, the path it names (for a
// read of a /proc/self/fd link, the path the descriptor was opened by; for a readlinkat, the name read; for a read, the
// path its file was opened by) and, for an open, its flags.
type probeCall struct {
	// "lstat", "stat", "open", "openat2", "readlink" (a link's text), "readlinkat", "fdlink" (the place /proc/self/fd
	// names), "opendata" (openData's opens of a file it reads), "read" and "pread" (its reads), "opendir" (a listing's
	// open) or "listdir" (its read of the entries)
	call  string
	path  string
	flags int
}

// errShortRead, answered by failProbes' fail for a read, a pread or a listing, makes that call return part of what it
// would (half the bytes asked, at least one; one entry of a listing, since a listing asks for far more than a folder
// holds), as a read of a pipe, a FUSE or a network file system may: the next call goes on from there.
var errShortRead = errors.New("a short read")

// failProbes routes sysOpen, sysLstat, sysStat, sysReadlink, sysOpenat2, sysReadlinkat, sysOpenData, sysRead, sysPread,
// sysOpenDir and readDirN through fail for the rest of the test: a non-nil answer is returned in place of the call's
// (errShortRead shortens a read or a listing instead).
func failProbes(t *testing.T, fail func(c probeCall) error) {
	t.Helper()
	open, lstat, stat, readlink, openat2, readlinkat := sysOpen, sysLstat, sysStat, sysReadlink, sysOpenat2, sysReadlinkat
	dataOpen, read, pread, openDir, readDir := sysOpenData, sysRead, sysPread, sysOpenDir, readDirN
	t.Cleanup(func() {
		sysOpen, sysLstat, sysStat, sysReadlink, sysOpenat2, sysReadlinkat = open, lstat, stat, readlink, openat2, readlinkat
		sysOpenData, sysRead, sysPread, sysOpenDir, readDirN = dataOpen, read, pread, openDir, readDir
	})
	// A file openData reads is opened twice, O_PATH by its path and then for reading through /proc/self/fd: both opens,
	// and every read of the second descriptor, are named by the path.
	dataPaths := map[int]string{}
	sysOpenData = func(p string, flags int, mode uint32) (int, error) {
		named := p
		if n, err := strconv.Atoi(strings.TrimPrefix(p, procSelfFD)); err == nil && strings.HasPrefix(p, procSelfFD) && dataPaths[n] != "" {
			named = dataPaths[n]
		}
		if err := fail(probeCall{"opendata", named, flags}); err != nil {
			return -1, err
		}
		fd, err := dataOpen(p, flags, mode)
		if err == nil {
			dataPaths[fd] = named
		}
		return fd, err
	}
	short := func(c probeCall, n int) (int, error) {
		err := fail(c)
		if errors.Is(err, errShortRead) {
			return max(1, n/2), nil
		}
		return n, err
	}
	sysRead = func(fd int, p []byte) (int, error) {
		n, err := short(probeCall{"read", dataPaths[fd], 0}, len(p))
		if err != nil {
			return 0, err
		}
		return read(fd, p[:n])
	}
	sysPread = func(fd int, p []byte, off int64) (int, error) {
		n, err := short(probeCall{"pread", dataPaths[fd], 0}, len(p))
		if err != nil {
			return 0, err
		}
		return pread(fd, p[:n], off)
	}
	sysOpenDir = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if err := fail(probeCall{"opendir", name, flag}); err != nil {
			return nil, &os.PathError{Op: "open", Path: name, Err: err}
		}
		return openDir(name, flag, perm)
	}
	readDirN = func(f *os.File, n int) ([]os.DirEntry, error) {
		err := fail(probeCall{"listdir", f.Name(), 0})
		switch {
		case errors.Is(err, errShortRead) && n > 0:
			return readDir(f, 1)
		case err != nil && !errors.Is(err, errShortRead):
			return nil, &os.PathError{Op: "readdirent", Path: f.Name(), Err: err}
		}
		return readDir(f, n)
	}
	sysReadlinkat = func(dirfd int, p string, buf []byte) (int, error) {
		if err := fail(probeCall{"readlinkat", p, 0}); err != nil {
			return 0, err
		}
		return readlinkat(dirfd, p, buf)
	}
	opened := map[int]probeCall{}
	sysOpen = func(p string, flags int, mode uint32) (int, error) {
		if err := fail(probeCall{"open", p, flags}); err != nil {
			return -1, err
		}
		fd, err := open(p, flags, mode)
		if err == nil {
			opened[fd] = probeCall{"fdlink", p, flags}
		}
		return fd, err
	}
	sysLstat = func(p string, st *unix.Stat_t) error {
		if err := fail(probeCall{"lstat", p, 0}); err != nil {
			return err
		}
		return lstat(p, st)
	}
	sysStat = func(p string, st *unix.Stat_t) error {
		if err := fail(probeCall{"stat", p, 0}); err != nil {
			return err
		}
		return stat(p, st)
	}
	sysReadlink = func(p string, buf []byte) (int, error) {
		c := probeCall{"readlink", p, 0}
		if n, err := strconv.Atoi(strings.TrimPrefix(p, procSelfFD)); err == nil && strings.HasPrefix(p, procSelfFD) {
			c = opened[n]
		}
		if err := fail(c); err != nil {
			return 0, err
		}
		return readlink(p, buf)
	}
	sysOpenat2 = func(dirfd int, p string, how *unix.OpenHow) (int, error) {
		if err := fail(probeCall{"openat2", p, int(how.Flags)}); err != nil {
			return -1, err
		}
		return openat2(dirfd, p, how)
	}
}

// faultOn fails the calls match picks with errno: the first times of them, from the nth such call on (n counts every
// call match picks; times past maxEINTR outlast every retry). hit is the path of the nth.
type faultOn struct {
	match        func(c probeCall) bool
	n, times     int
	errno        unix.Errno
	seen, failed int
	hit          string
}

func (f *faultOn) fail(c probeCall) error {
	if !f.match(c) {
		return nil
	}
	if f.hit == "" {
		if f.seen++; f.seen == f.n {
			f.hit = c.path
		}
	}
	if c.path == f.hit && f.failed < f.times {
		f.failed++
		return f.errno
	}
	return nil
}

// following picks the opens of a path whose last name starts with prefix that follow a final link.
func following(prefix string) func(c probeCall) bool {
	return func(c probeCall) bool {
		return c.call == "open" && c.flags&unix.O_NOFOLLOW == 0 && strings.HasPrefix(filepath.Base(c.path), prefix)
	}
}

// after picks the calls match picks from the (k+1)th on, for a probe that follows k others of the same call and path.
func after(k int, match func(c probeCall) bool) func(c probeCall) bool {
	seen := 0
	return func(c probeCall) bool {
		if !match(c) {
			return false
		}
		if seen < k {
			seen++
			return false
		}
		return true
	}
}

// callOn picks the calls of one kind of the path p, with or without O_NOFOLLOW for an open or a descriptor's name.
func callOn(call, p string, nofollow bool) func(c probeCall) bool {
	return func(c probeCall) bool {
		return c.call == call && c.path == p && (call != "open" && call != "fdlink" || (c.flags&unix.O_NOFOLLOW != 0) == nofollow)
	}
}

// probeRefusal is the error of a compile a probe failure refused that names path and holds every one of words; nil when
// there is none.
func probeRefusal(ds []Diagnostic, path string, words ...string) *Diagnostic {
	for i := range ds {
		d := &ds[i]
		if !d.IsError() || d.Code != CodeUnenforced || !strings.Contains(d.Message, strconv.Quote(path)) || !strings.Contains(d.Message, "not compiled") {
			continue
		}
		if !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(d.Message+" "+d.Fix, w) }) {
			return d
		}
	}
	return nil
}

// deepFile makes dir/d/.../d, levels deep, with name in the deepest folder, from descriptors, since the whole path is
// past PATH_MAX.
func deepFile(t *testing.T, dir string, levels int, name string) {
	t.Helper()
	deepChain(t, dir, levels)
	dfd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < levels; i++ {
		next, err := unix.Openat(dfd, "d", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		_ = unix.Close(dfd)
		if err != nil {
			t.Fatal(err)
		}
		dfd = next
	}
	defer func() { _ = unix.Close(dfd) }()
	ffd, err := unix.Openat(dfd, name, unix.O_CREAT|unix.O_WRONLY|unix.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(ffd)
}

// TestProbeUnnamedPlaceRefuses: a link whose walk lands at a place spelled with PATH_MAX bytes or more is opened by
// the kernel, but /proc/self/fd cannot name where it landed, so no rule can be held there. The compile is refused,
// naming the link, the same way at every compile of the tree.
func TestProbeUnnamedPlaceRefuses(t *testing.T) {
	t.Parallel()
	const levels = 2040 // 4080 bytes of "/d": the link's text stays under PATH_MAX, the place it leads to does not
	t.Run("a hooks folder", func(t *testing.T) {
		f := newFixture(t)
		work := filepath.Join(f.project, "work")
		gitRepo(t, f, filepath.Join(work, "r"))
		hooks := filepath.Join(work, "r", ".git", "hooks")
		if err := os.Remove(hooks); err != nil {
			t.Fatal(err)
		}
		deepChain(t, filepath.Join(work, "deep"), levels)
		mustSymlink(t, "../../deep"+strings.Repeat("/d", levels), hooks)
		if n := len(work + "/deep" + strings.Repeat("/d", levels)); n < unix.PathMax {
			t.Fatalf("the hooks folder is spelled with %d bytes, want PATH_MAX or more", n)
		}
		rt, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"), f.machine, f.opts()...)
		if err == nil || rt != nil || probeRefusal(ds, hooks, "4096 bytes or more") == nil {
			var rows []string
			if rt != nil {
				for _, r := range ordinaryDenyWriteRows(rt) {
					rows = append(rows, r.Path+" -> "+r.Resolved)
				}
			}
			t.Fatalf("a hooks link to a place past PATH_MAX compiled (table %v, error %v), the deny_write rows %q\n%s", rt != nil, err, rows, render(ds))
		}
	})
	t.Run("a .env file", func(t *testing.T) {
		f := newFixture(t)
		deepFile(t, filepath.Join(f.project, "deep"), levels, "s")
		env := filepath.Join(f.project, ".env.deep")
		mustSymlink(t, "deep"+strings.Repeat("/d", levels)+"/s", env)
		rt, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\n"), f.machine, f.opts()...)
		if err == nil || rt != nil || probeRefusal(ds, env, "4096 bytes or more") == nil {
			row := "none"
			if rt != nil {
				if r := findFS(rt, FSDenyRead, env); r != nil {
					row = r.Path + " -> " + r.Resolved
				}
			}
			t.Fatalf("a .env link to a file past PATH_MAX compiled (table %v, error %v), its deny_read row %s\n%s", rt != nil, err, row, render(ds))
		}
	})
}

// TestProbeFailureRefuses: what a probe answers is the tree's, not the machine's. The .env scan's plant at its link
// budget, 256 links to one file, is compiled with the hundredth open that follows one of them failing as a machine
// fails (ENOMEM, EMFILE, ENFILE, EIO, an interruption past every retry): the compile is refused, naming the link and
// the error, and says to compile again. An open interrupted a few times, or answering ELOOP once, is retried, and every
// row is where its link leads.
func TestProbeFailureRefuses(t *testing.T) {
	plant := func(t *testing.T) (*fixture, string, []string) {
		t.Helper()
		f := newFixture(t)
		target := filepath.Join(f.root, "target")
		f.file(target, "S=1", 0o600)
		var envs []string
		for i := 0; i < envScanMaxLinks; i++ {
			p := filepath.Join(f.project, ".env.l"+strconv.Itoa(i))
			mustSymlink(t, target, p)
			envs = append(envs, p)
		}
		return f, target, envs
	}
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	for _, c := range []struct {
		errno unix.Errno
		times int
	}{{unix.ENOMEM, 1}, {unix.EMFILE, 1}, {unix.ENFILE, 1}, {unix.EIO, 1}, {unix.EINTR, maxEINTR + 1}, {unix.ELOOP, 2}} {
		t.Run(c.errno.Error(), func(t *testing.T) {
			f, _, _ := plant(t)
			fault := &faultOn{match: following(".env.l"), n: 100, times: c.times, errno: c.errno}
			failProbes(t, fault.fail)
			rt, ds, err := Compile(f.load(head), f.machine, f.opts()...)
			if fault.hit == "" {
				t.Fatalf("no open of a .env link was failed (%d seen)", fault.seen)
			}
			if err == nil || rt != nil || probeRefusal(ds, fault.hit, c.errno.Error(), "compile again") == nil {
				row := "none"
				if rt != nil {
					if r := findFS(rt, FSDenyRead, fault.hit); r != nil {
						row = r.Path + " -> " + r.Resolved
					}
				}
				t.Fatalf("the open of %s failed with %v, and the compile gave a table (%v, error %v), its row %s\n%s", fault.hit, c.errno, rt != nil, err, row, render(ds))
			}
		})
	}
	// An interruption is retried, and so is one ELOOP: the kernel answers it now and then for a walk within its 40
	// links (one of a chain of 40, measured), where a loop answers it again.
	for _, c := range []struct {
		errno unix.Errno
		times int
	}{{unix.EINTR, 3}, {unix.ELOOP, 1}} {
		t.Run(c.errno.Error()+", retried", func(t *testing.T) {
			f, target, envs := plant(t)
			fault := &faultOn{match: following(".env.l"), n: 100, times: c.times, errno: c.errno}
			failProbes(t, fault.fail)
			rt, ds, err := Compile(f.load(head), f.machine, f.opts()...)
			if err != nil || fault.failed != c.times {
				t.Fatalf("an open answering %v %d times refused the compile: %v\n%s", c.errno, fault.failed, err, render(ds))
			}
			for _, p := range envs {
				if r := findFS(rt, FSDenyRead, p); r == nil || r.Resolved != target {
					t.Fatalf("%s is not held where it leads, %s: %+v", p, target, r)
				}
			}
		})
	}
	t.Run("the first four failures named", func(t *testing.T) {
		f, _, _ := plant(t)
		match := following(".env.l")
		failProbes(t, func(c probeCall) error {
			if match(c) {
				return unix.ENOMEM
			}
			return nil
		})
		_, ds, err := Compile(f.load(head), f.machine, f.opts()...)
		var named []string
		for _, d := range ds {
			if d.IsError() && strings.Contains(d.Message, "cannot allocate memory") && strings.Contains(d.Message, "not compiled") {
				named = append(named, d.Message)
			}
		}
		if err == nil || len(named) != 4 {
			t.Fatalf("every .env link's open failed, and the compile named %d of them (want the first four, error %v)\n%s", len(named), err, render(ds))
		}
	})
	t.Run("a candidate's lstat answering ELOOP once, retried", func(t *testing.T) {
		f := newFixture(t)
		p := filepath.Join(f.project, "work", ".claude")
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		fault := &faultOn{match: callOn("lstat", p, false), n: 1, times: 1, errno: unix.ELOOP}
		failProbes(t, fault.fail)
		rt, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"), f.machine, f.opts()...)
		if err != nil || fault.failed != 1 || !slices.Contains(denyWritePaths(rt), p) {
			t.Fatalf("a candidate whose lstat answered ELOOP once is not in the set (error %v, failed %d)\n%s", err, fault.failed, render(ds))
		}
	})
}

// TestProbeFailureRefusesEverySite: each probe a compile makes of a place an agent can shape, failing as a machine
// fails, refuses the compile, naming the path: the deny_write candidate's lstat, its following open and the read of
// /proc/self/fd after it, its link's own place; the search's look at a git directory (a .git, a bare repository's
// HEAD, the git directory's identity, a .git link's text, a dangling config's lstat); a core.hooksPath placed across a
// "..", a deny_read glob through a linked folder, and a declared path placed name by name; and the walks that find the
// names held on a target's way (ADR 0177): the folder of a place not there and that place's lstat, the walk of a
// target that is there and the lstat of each name on it, and the walk of a row's spelling for the links it passes.
func TestProbeFailureRefusesEverySite(t *testing.T) {
	const writeWork = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"
	for _, c := range []struct {
		name     string
		contract string
		// plant makes the tree and names the probe to fail, and the path the refusal must name.
		plant func(t *testing.T, f *fixture) (match func(probeCall) bool, named string)
	}{
		{"a candidate's lstat", writeWork, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			p := filepath.Join(f.project, "work", ".claude")
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			return callOn("lstat", p, false), p
		}},
		{"a hooks link's following open", writeWork, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			hooks := linkedHooksRepo(t, f, filepath.Join(f.project, "work", "hooks-real"))
			return callOn("open", hooks, false), hooks
		}},
		{"the place /proc names for a hooks link", writeWork, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			hooks := linkedHooksRepo(t, f, filepath.Join(f.project, "work", "hooks-real"))
			return callOn("fdlink", hooks, false), hooks
		}},
		{"a hooks link's own place", writeWork, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			hooks := linkedHooksRepo(t, f, filepath.Join(f.root, "shared-hooks"))
			return callOn("open", hooks, true), hooks
		}},
		{"a .git's lstat", writeWork, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			return callOn("lstat", filepath.Join(r, ".git"), false), filepath.Join(r, ".git")
		}},
		{"a bare repository's HEAD", writeWork, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			r := filepath.Join(f.project, "work", "tmp")
			gitRepo(t, f, r)
			bare := filepath.Join(f.project, "work", "bare.git")
			if err := os.Rename(filepath.Join(r, ".git"), bare); err != nil {
				t.Fatal(err)
			}
			return callOn("lstat", filepath.Join(bare, "HEAD"), false), filepath.Join(bare, "HEAD")
		}},
		{"a git directory's identity", writeWork, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			return callOn("stat", filepath.Join(r, ".git"), false), filepath.Join(r, ".git")
		}},
		{"a .git link's text", writeWork, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			store := filepath.Join(f.project, "store")
			gitRepo(t, f, filepath.Join(store, "tmp"))
			if err := os.Rename(filepath.Join(store, "tmp", ".git"), filepath.Join(store, "repo.git")); err != nil {
				t.Fatal(err)
			}
			dot := filepath.Join(f.project, "work", "repo", ".git")
			if err := os.MkdirAll(filepath.Dir(dot), 0o755); err != nil {
				t.Fatal(err)
			}
			mustSymlink(t, filepath.Join(store, "repo.git"), dot)
			return callOn("readlink", dot, false), dot
		}},
		{"a dangling config's lstat", writeWork, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			cw := filepath.Join(r, ".git", "config.worktree")
			mustSymlink(t, filepath.Join(f.root, "nowhere"), cw)
			return callOn("lstat", cw, false), cw
		}},
		{"a core.hooksPath across a link and ..", writeWork, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			f.file(filepath.Join(r, ".git", "config"), "[core]\n\thooksPath = l/../h\n", 0o644)
			if err := os.MkdirAll(filepath.Join(f.project, "work", "a", "b"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(f.project, "work", "a", "h"), 0o755); err != nil {
				t.Fatal(err)
			}
			mustSymlink(t, "../a/b", filepath.Join(r, "l"))
			up := filepath.Join(r, "l") + "/.."
			return callOn("open", up, false), up
		}},
		{"a deny_read glob through a linked folder", "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  deny_read: [\"linked/*.key\"]\n",
			func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
				if err := os.Mkdir(filepath.Join(f.project, "keys"), 0o755); err != nil {
					t.Fatal(err)
				}
				f.file(filepath.Join(f.project, "keys", "a.key"), "k", 0o600)
				linked := filepath.Join(f.project, "linked")
				mustSymlink(t, "keys", linked)
				return callOn("open", linked, false), linked
			}},
		{"a declared path placed name by name", "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"l/new/\"]\n",
			func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
				l := filepath.Join(f.project, "l")
				mustSymlink(t, filepath.Join(f.root, "elsewhere"), l)
				return func(c probeCall) bool { return c.call == "readlinkat" && c.path == "l" }, l
			}},
		// The names held on a target's way (namesOnTheWay, denyWriteThrough).
		{"the folder of a place not there", writeWork, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			return callOn("open", r, false), r
		}},
		{"the lstat of a place not there", writeWork, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			p := filepath.Join(r, ".claude")
			return after(1, callOn("lstat", p, false)), p // the first is the candidate's own (above)
		}},
		{"the walk of a target that is there", writeWork, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			hooks := linkedHooksRepo(t, f, filepath.Join(f.project, "work", "hooks-real"))
			return func(c probeCall) bool { return c.call == "readlinkat" && c.path == "hooks" }, hooks
		}},
		{"the lstat of a name on a target's way", writeWork, func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			hooks := linkedHooksRepo(t, f, filepath.Join(f.project, "work", "hooks-real"))
			return after(2, callOn("lstat", hooks, false)), hooks // the candidate's own, then the look for a place not there
		}},
		// The fs.ask scope's search, compiled on a copy of the compiler (fsAsk).
		{"an ask scope's hooks link's following open", "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  ask: [\"work/\"]\n",
			func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
				hooks := linkedHooksRepo(t, f, filepath.Join(f.project, "work", "hooks-real"))
				return callOn("open", hooks, false), hooks
			}},
		{"the walk of a row's spelling", "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n  deny_write: [\"work/l/x\"]\n",
			func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
				real := filepath.Join(f.project, "work", "real")
				if err := os.MkdirAll(real, 0o755); err != nil {
					t.Fatal(err)
				}
				f.file(filepath.Join(real, "x"), "x", 0o644)
				l := filepath.Join(f.project, "work", "l")
				mustSymlink(t, "real", l)
				return func(c probeCall) bool { return c.call == "readlinkat" && c.path == "l" }, l
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			match, named := c.plant(t, f)
			fault := &faultOn{match: match, n: 1, times: 1 << 20, errno: unix.ENOMEM}
			failProbes(t, fault.fail)
			rt, ds, err := Compile(f.load(c.contract), f.machine, f.opts()...)
			if fault.failed == 0 {
				t.Fatalf("the probe of %s was never made", named)
			}
			if err == nil || rt != nil || probeRefusal(ds, named, unix.ENOMEM.Error(), "compile again") == nil {
				t.Fatalf("the probe of %s failed with ENOMEM %d times, and the compile gave a table (%v, error %v)\n%s", named, fault.failed, rt != nil, err, render(ds))
			}
		})
	}
}

// TestPathAnswerASecondLookDoesNotGiveRefuses: an answer a path gives of itself that leaves out what lies there (ENOTDIR,
// a file in the way; ELOOP, a loop; ENAMETOOLONG, a name too long) holds only where a second look at the path gives it
// too. One look that answers it alone, while the tree holds a folder or a file there, refuses the compile with the advice
// to compile again, naming the path, at each look of the deny_write search that kept such an answer and dropped a row: a
// candidate's lstat, the lstat of a repository's .git, the lstat of a git directory's file the search could not read, and
// the look at the folder of a place not there. The answers the tree gives every look are kept (TestProbeAnswersKept,
// TestUnfollowedLinkNamed).
func TestPathAnswerASecondLookDoesNotGiveRefuses(t *testing.T) {
	const writeWork = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"
	for _, c := range []struct {
		name string
		// plant makes the tree and names the probe to fail, and the path the refusal must name.
		plant func(t *testing.T, f *fixture) (match func(probeCall) bool, named string)
	}{
		{"a candidate's lstat", func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			p := filepath.Join(f.project, "work", ".claude")
			mkdir(t, p)
			return callOn("lstat", p, false), p
		}},
		{"a candidate not there", func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			mkdir(t, filepath.Join(f.project, "work"))
			p := filepath.Join(f.project, "work", ".codex")
			return callOn("lstat", p, false), p
		}},
		{"a .git's lstat", func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			return callOn("lstat", filepath.Join(r, ".git"), false), filepath.Join(r, ".git")
		}},
		{"a git directory's file it could not read", func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			p := filepath.Join(r, ".git", "commondir")
			return callOn("lstat", p, false), p
		}},
		{"the folder of a place not there", func(t *testing.T, f *fixture) (func(probeCall) bool, string) {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			return callOn("lstat", r, false), r
		}},
	} {
		for _, errno := range []unix.Errno{unix.ENOTDIR, unix.ELOOP, unix.ENAMETOOLONG} {
			t.Run(c.name+", "+unix.ErrnoName(errno), func(t *testing.T) {
				f := newFixture(t)
				match, named := c.plant(t, f)
				fault := &faultOn{match: match, n: 1, times: 1 << 20, errno: errno}
				failProbes(t, fault.fail)
				rt, ds, err := Compile(f.load(writeWork), f.machine, f.opts()...)
				if fault.failed == 0 {
					t.Fatalf("the probe of %s was never made", named)
				}
				if err == nil || rt != nil || probeRefusal(ds, named, errno.Error(), "compile again") == nil {
					var rows []string
					if rt != nil {
						rows = denyWritePaths(rt)
					}
					t.Fatalf("the lstat of %s answered %v alone, and the compile gave a table (%v, error %v), its deny_write set %q\n%s",
						named, errno, rt != nil, err, rows, render(ds))
				}
			})
		}
	}
}

// TestListingASecondLookDoesNotGiveRefuses: a folder a listing found, whose own listing then answers ENOTDIR (no folder)
// or ELOOP (a link in its place) where a second look finds the folder, hides what it holds: the deny_write search's
// walk for repositories, the .env scan and a deny_read pattern's listing (ENOTDIR: it resolves a link before it lists)
// each refuse the compile with the advice to compile again, naming the folder. Each folder lies where only that scan
// lists it.
func TestListingASecondLookDoesNotGiveRefuses(t *testing.T) {
	const head = "version: 0\nname: t\ncommand: [\"python\"]\n"
	for _, c := range []struct {
		name   string
		errnos []unix.Errno
		// plant makes the tree and returns the contract and the folder whose listing fails.
		plant func(t *testing.T, f *fixture) (contract, dir string)
	}{
		{"the deny_write search's walk", []unix.Errno{unix.ENOTDIR, unix.ELOOP}, func(t *testing.T, f *fixture) (string, string) {
			w := filepath.Join(f.root, "w")
			gitRepo(t, f, filepath.Join(w, "sub", "r"))
			return head + "fs:\n  write: [" + strconv.Quote(w+"/") + "]\n", filepath.Join(w, "sub")
		}},
		{"the .env scan", []unix.Errno{unix.ENOTDIR, unix.ELOOP}, func(t *testing.T, f *fixture) (string, string) {
			sub := filepath.Join(f.project, "sub")
			mkdir(t, sub)
			f.file(filepath.Join(sub, ".env"), "K=v\n", 0o600)
			return head, sub
		}},
		{"a deny_read pattern's folder", []unix.Errno{unix.ENOTDIR}, func(t *testing.T, f *fixture) (string, string) {
			keys := filepath.Join(f.root, "keys")
			mkdir(t, keys)
			f.file(filepath.Join(keys, "a.key"), "k", 0o600)
			return head + "fs:\n  deny_read: [" + strconv.Quote(keys+"/*.key") + "]\n", keys
		}},
	} {
		for _, errno := range c.errnos {
			t.Run(c.name+", "+unix.ErrnoName(errno), func(t *testing.T) {
				f := newFixture(t)
				contract, dir := c.plant(t, f)
				fault := &faultOn{match: callOn("opendir", dir, false), n: 1, times: 1 << 20, errno: errno}
				failProbes(t, fault.fail)
				rt, ds, err := Compile(f.load(contract), f.machine, f.opts()...)
				if fault.failed == 0 {
					t.Fatalf("the listing of %s was never made", dir)
				}
				if err == nil || rt != nil || probeRefusal(ds, dir, errno.Error(), "compile again") == nil {
					t.Fatalf("the listing of %s answered %v alone, and the compile gave a table (%v, error %v)\n%s", dir, errno, rt != nil, err, render(ds))
				}
			})
		}
	}
}

// TestUnfollowedLinkNamed (SHOULD-B1): a link of the built-in deny_write set beneath a write entry whose walk compile
// cannot follow to its end (it loops) holds no name on its way, and the set holds the link alone: compile says so in
// a warning of its own that names the link (ADR 0177).
func TestUnfollowedLinkNamed(t *testing.T) {
	f := newFixture(t)
	r := filepath.Join(f.project, "work", "r")
	gitRepo(t, f, r)
	claude := filepath.Join(r, ".claude")
	mustSymlink(t, ".claude", claude)
	rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"))
	if !slices.ContainsFunc(ordinaryDenyWriteRows(rt), func(r FSRule) bool { return r.Path == claude }) {
		t.Fatalf("the looping link %s is not held at its own name: %v", claude, denyWritePaths(rt))
	}
	if !slices.ContainsFunc(ds, func(d Diagnostic) bool {
		return d.Severity == SeverityWarning && strings.Contains(d.Message, claude) && strings.Contains(d.Message, "could not follow to its end")
	}) {
		t.Fatalf("no warning names the link compile could not follow:\n%s", render(ds))
	}
}

// TestMagicLinkValueRefuses (T-A7): a value git reads to choose where hooks run or a git directory lies, whose walk
// passes a link of the process that walks it (/proc/self/cwd, /dev/fd/N), leads where compile stands, not where git
// stands when it reads the value: the compile is refused, naming the file that holds the value and the value. A
// core.hooksPath in a repository's config, a .git file's gitdir, a git directory's commondir and a .git link's text.
func TestMagicLinkValueRefuses(t *testing.T) {
	const writeWork = "version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"
	for _, c := range []struct {
		name string
		// plant makes the tree and names the file holding the value, and the value.
		plant func(t *testing.T, f *fixture) (file, value string)
	}{
		{"a core.hooksPath", func(t *testing.T, f *fixture) (string, string) {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			if err := os.MkdirAll(filepath.Join(r, ".githooks"), 0o755); err != nil {
				t.Fatal(err)
			}
			cfg := filepath.Join(r, ".git", "config")
			f.file(cfg, "[core]\n\thooksPath = /proc/self/cwd/.githooks\n", 0o644)
			return cfg, "/proc/self/cwd/.githooks"
		}},
		{"a .git file's gitdir", func(t *testing.T, f *fixture) (string, string) {
			r := filepath.Join(f.project, "work", "r")
			if err := os.MkdirAll(r, 0o755); err != nil {
				t.Fatal(err)
			}
			dot := filepath.Join(r, ".git")
			f.file(dot, "gitdir: /proc/self/cwd\n", 0o644)
			return dot, "/proc/self/cwd"
		}},
		{"a git directory's commondir", func(t *testing.T, f *fixture) (string, string) {
			r := filepath.Join(f.project, "work", "r")
			gitRepo(t, f, r)
			cd := filepath.Join(r, ".git", "commondir")
			f.file(cd, "/dev/fd/0\n", 0o644)
			return cd, "/dev/fd/0"
		}},
		{"a .git link's text", func(t *testing.T, f *fixture) (string, string) {
			r := filepath.Join(f.project, "work", "r")
			if err := os.MkdirAll(r, 0o755); err != nil {
				t.Fatal(err)
			}
			dot := filepath.Join(r, ".git")
			mustSymlink(t, "/proc/self/cwd", dot)
			return dot, "/proc/self/cwd"
		}},
		// Whatever compile's own walk answers past the link: a file where its working folder has one in the way
		// (ENOTDIR), or a folder there of another account's that this user may not search (EACCES).
		{"a core.hooksPath past a file in the walking process's folder", func(t *testing.T, f *fixture) (string, string) {
			return hooksThroughCwd(t, f, func(cwd string) { f.file(filepath.Join(cwd, "f"), "", 0o644) }, "/proc/self/cwd/f/hooks")
		}},
		{"a core.hooksPath into another account's folder there", func(t *testing.T, f *fixture) (string, string) {
			if os.Geteuid() == 0 {
				t.Skip("root searches a folder whatever its mode")
			}
			return hooksThroughCwd(t, f, func(cwd string) {
				mkdir(t, filepath.Join(cwd, "f", "hooks"))
				chmodFor(t, filepath.Join(cwd, "f"), 0, 0o755)
				asAnotherAccount(t)
			}, "/proc/self/cwd/f/hooks")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			contract := f.load(writeWork) // before a plant moves the test into another folder
			file, value := c.plant(t, f)
			rt, ds, err := Compile(contract, f.machine, f.opts()...)
			refused := false
			for _, d := range ds {
				if d.IsError() && strings.Contains(d.Message, strconv.Quote(file)) && strings.Contains(d.Message, strconv.Quote(value)) &&
					strings.Contains(d.Message, "not compiled") && !strings.Contains(d.Fix, "compile again") {
					refused = true
				}
			}
			if err == nil || rt != nil || !refused {
				var rows []string
				if rt != nil {
					for _, r := range ordinaryDenyWriteRows(rt) {
						rows = append(rows, r.Path+" -> "+r.Resolved)
					}
				}
				t.Fatalf("%s holds %q, a value through a link of the process that reads it, and the compile gave a table (%v, error %v), its deny_write rows %q\n%s", file, value, rt != nil, err, rows, render(ds))
			}
		})
	}
}

// hooksThroughCwd makes the repository work/r whose config holds core.hooksPath = value, moves the test into a folder of
// its own, which plant fills, and returns the config and the value: /proc/self/cwd is that folder for compile.
func hooksThroughCwd(t *testing.T, f *fixture, plant func(cwd string), value string) (string, string) {
	t.Helper()
	r := filepath.Join(f.project, "work", "r")
	gitRepo(t, f, r)
	cfg := filepath.Join(r, ".git", "config")
	f.file(cfg, "[core]\n\thooksPath = "+value+"\n", 0o644)
	cwd := filepath.Join(f.root, "elsewhere")
	mkdir(t, cwd)
	plant(cwd)
	t.Chdir(cwd)
	return cfg, value
}

// linkedHooksRepo makes the repository work/r whose .git/hooks is a link to the folder real, and returns the link.
func linkedHooksRepo(t *testing.T, f *fixture, real string) string {
	t.Helper()
	r := filepath.Join(f.project, "work", "r")
	gitRepo(t, f, r)
	hooks := filepath.Join(r, ".git", "hooks")
	if err := os.Remove(hooks); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, real, hooks)
	return hooks
}

// TestProbeNoFollowSecondELOOPRefuses: the open that names a link itself, which follows the links on its way and not
// the last, answering ELOOP twice where compile's own walk places its folder within 40 links, is the kernel's
// answer, not the path's: the compile is refused with the advice to compile again, as for a following open
// (TestProbeFailureRefuses), where the link was held by its target's name alone.
func TestProbeNoFollowSecondELOOPRefuses(t *testing.T) {
	f := newFixture(t)
	link := linkedHooksRepo(t, f, filepath.Join(f.project, "work", "real", "hooks"))
	fault := &faultOn{match: callOn("open", link, true), n: 1, times: 2, errno: unix.ELOOP}
	failProbes(t, fault.fail)
	rt, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"), f.machine, f.opts()...)
	if fault.failed == 0 {
		t.Fatalf("the open of %s that names the link was never made", link)
	}
	if err == nil || rt != nil || probeRefusal(ds, link, unix.ELOOP.Error(), "compile again") == nil {
		t.Fatalf("the open of %s answered ELOOP twice, and the compile gave a table (%v, error %v)\n%s", link, rt != nil, err, render(ds))
	}
}

// TestProbeAnswersKept: the errors that are a path's own answer keep it. Each is the same at every compile of the
// tree, so each compiles as it did: a link leading nowhere (ENOENT), a loop of links (ELOOP), a name past NAME_MAX in a
// link's text (ENAMETOOLONG), a folder on the way that is a file (ENOTDIR), one of another account's this process may
// not search (EACCES; one of the agent's own refuses, TestLockedFolderRefuses).
func TestProbeAnswersKept(t *testing.T) {
	asAnotherAccount(t)
	f := newFixture(t)
	work := filepath.Join(f.project, "work")
	gitRepo(t, f, filepath.Join(work, "r"))
	for name, text := range map[string]string{
		"dangling": filepath.Join(f.root, "nowhere"),
		"loop":     ".env.loop",
		"long":     strings.Repeat("n", 300),
		"notdir":   filepath.Join(f.project, "plain", "x"),
		"locked":   filepath.Join(f.root, "locked", "in", "s"),
	} {
		mustSymlink(t, text, filepath.Join(work, ".env."+name))
	}
	f.file(filepath.Join(f.project, "plain"), "", 0o644)
	locked := filepath.Join(f.root, "locked")
	if err := os.MkdirAll(filepath.Join(locked, "in"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.file(filepath.Join(locked, "in", "s"), "S=1", 0o600)
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	rt, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\nfs:\n  write: [\"work/\"]\n"), f.machine, f.opts()...)
	if err != nil {
		t.Fatalf("the path's own answers refused the compile: %v\n%s", err, render(ds))
	}
	for _, name := range []string{"dangling", "loop", "long", "notdir", "locked"} {
		if findFS(rt, FSDenyRead, filepath.Join(work, ".env."+name)) == nil {
			t.Errorf(".env.%s is not in the table", name)
		}
	}
}
